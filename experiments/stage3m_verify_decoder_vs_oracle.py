#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3m: Clean-room Python LZRAVEN decoder (non-BCJ) verified byte-for-byte against macOS oracle!"""

import os
import pathlib
import random
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle

# Canonical 14-state DFA derived in Stage 3l:
# States 0..8 = literal states (LIT_CMD_INIT); States 9..13 = match states (MAT_CMD_INIT)
# Matches RavGetLitLamContext.lut = [4, 3, 3, 2, 1, 2, 1, 2, 1, 0, 0, 0, 0, 0]
LIT_LAM_CTX = [4, 3, 3, 2, 1, 2, 1, 2, 1, 0, 0, 0, 0, 0]

# Next state on literal (cmd=16):
NEXT_LIT = [0, 0, 0, 1, 3, 1, 5, 2, 7, 4, 6, 8, 4, 6]
# Next state on fresh match (cmd=0..6): 9 if state < 9 else 12
# Next state on short rep (cmd=7):      11 if state < 9 else 13
# Next state on rep (cmd=8..15):        10 if state < 9 else 13

LIT_CMD_INIT = [17, 1, 1, 1, 1, 1, 1, 17, 17, 1, 1, 1, 1, 1, 1, 1]
MAT_CMD_INIT = [17, 17, 17, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]


def make_cdf(counts):
    cdf = []
    s = 0
    for c in counts:
        s += c * 256
        cdf.append(s)
    return cdf


UNIFORM = [1024 * (j + 1) for j in range(16)]


def update_cdf(cdf, sym, rate):
    for j in range(15):
        if j < sym:
            cdf[j] += (32 * (j + 1) - cdf[j]) >> rate
        else:
            cdf[j] -= (cdf[j] - (16384 - 32 * (15 - j))) >> rate


class RansDecoder:
    def __init__(self, payload: bytes):
        if len(payload) < 4 or (len(payload) & 3) != 0:
            raise ValueError("Invalid payload length")
        self.words = struct.unpack(f"<{len(payload) // 4}I", payload)
        self.idx = 1
        self.st = [0] * 8
        self.st[0] = self.words[0]
        for i in range(1, 8):
            lo = self._bypass_slot(0, 32)
            k = self._bypass_slot(0, 5)
            hi = self._bypass_slot(0, k)
            self.st[i] = (((1 << k) | hi) << 32) | lo
        self.slot = 0

    def _renorm(self, s):
        if self.st[s] < (1 << 32):
            if self.idx >= len(self.words):
                raise ValueError("Truncated rANS word stream")
            self.st[s] = (self.st[s] << 32) | self.words[self.idx]
            self.idx += 1

    def _bypass_slot(self, s, nbits):
        if nbits == 0:
            return 0
        self._renorm(s)
        v = self.st[s] & ((1 << nbits) - 1)
        self.st[s] >>= nbits
        return v

    def bypass(self, nbits):
        s = self.slot
        self.slot = (self.slot + 1) & 7
        return self._bypass_slot(s, nbits)

    def decode_bin(self, prob_arr, idx):
        s = self.slot
        self.slot = (self.slot + 1) & 7
        self._renorm(s)
        x = self.st[s]
        r = x & 0x3FFF
        p = prob_arr[idx]
        if r < p:
            self.st[s] = p * (x >> 14) + r
            prob_arr[idx] = p + ((16384 - p) >> 5)
            return 1
        else:
            self.st[s] = (16384 - p) * (x >> 14) + (r - p)
            prob_arr[idx] = p - (p >> 5)
            return 0

    def decode_16(self, cdf, rate):
        s = self.slot
        self.slot = (self.slot + 1) & 7
        self._renorm(s)
        x = self.st[s]
        r = x & 0x3FFF
        sym = 0
        while sym < 15 and r >= cdf[sym]:
            sym += 1
        cum = 0 if sym == 0 else cdf[sym - 1]
        freq = cdf[sym] - cum
        self.st[s] = freq * (x >> 14) + (r - cum)
        update_cdf(cdf, sym, rate)
        return sym


def decode_lzraven(data: bytes) -> bytes:
    if len(data) < 12:
        raise ValueError("Stream too short")
    magic, params = struct.unpack_from("<II", data, 0)
    if magic != 0xECCA002B or (params & 0x03FFFFFF) != 0:
        raise ValueError("Invalid stream header")

    # Persistent decoder model
    is_match = [8192] * (14 * 4)
    cmd_cdfs = [make_cdf(LIT_CMD_INIT) for _ in range(9)] + [make_cdf(MAT_CMD_INIT) for _ in range(5)]
    lit_mat_hi = [[[list(UNIFORM) for _ in range(16)] for _ in range(4)] for _ in range(3)]
    lit_mat_lo = [[list(UNIFORM) for _ in range(16)] for _ in range(3)]
    lit_norm_hi = [[list(UNIFORM) for _ in range(4)] for _ in range(4)]
    lit_norm_lo = [[[list(UNIFORM) for _ in range(16)] for _ in range(4)] for _ in range(4)]
    rep_short = [list(UNIFORM) for _ in range(4)]
    match_s1 = [[list(UNIFORM) for _ in range(4)] for _ in range(7)]
    match_e10 = list(UNIFORM)
    match_r2 = [list(UNIFORM) for _ in range(4)]
    match_e14 = list(UNIFORM)
    rep_s1 = [list(UNIFORM) for _ in range(4)]
    rep_e10 = list(UNIFORM)
    rep_r2 = [list(UNIFORM) for _ in range(4)]
    rep_e14 = list(UNIFORM)
    dist_d1 = [list(UNIFORM) for _ in range(7)]
    dist_d2 = [list(UNIFORM) for _ in range(7)]

    state = 0
    reps = [1, 1, 1, 1]
    prev_block_len = 0
    out = bytearray()

    def decode_ladder(dec, s1_arr, e10, r2_arr, e14, ps):
        s1 = dec.decode_16(s1_arr[ps], 6)
        if s1 <= 9:
            return s1
        elif s1 == 10:
            return 10 + dec.decode_16(e10, 6)
        elif s1 <= 13:
            return 16 * s1 + dec.decode_16(r2_arr[ps], 6) - 150
        elif s1 == 14:
            e = dec.decode_16(e14, 6)
            r2 = dec.decode_16(r2_arr[ps], 6)
            return 16 * (e + 14) + r2 - 150
        else:
            return 330

    off = 8
    while off + 4 <= len(data):
        bhdr, = struct.unpack_from("<I", data, off)
        off += 4
        if bhdr == 0:
            break
        psize = bhdr >> 12
        flags = bhdr & 0xFFF
        if off + psize > len(data):
            raise ValueError("Truncated block")
        payload = data[off:off + psize]
        off += psize

        if flags & 1:
            out.extend(payload)
            continue
        if flags & 6:
            raise NotImplementedError(f"BCJ filter flags=0x{flags:03x} not yet implemented")

        dec = RansDecoder(payload)
        # Decode block length delta
        nb = dec.bypass(5)
        if nb == 0:
            delta = 0
        else:
            raw_v = (1 << nb) | dec.bypass(nb)
            mag = raw_v >> 1
            delta = mag if (raw_v & 1) else -mag
        block_len = prev_block_len + delta
        prev_block_len = block_len
        if block_len < 64 or block_len > 524288:
            raise ValueError(f"Invalid block_len={block_len}")

        block_start = len(out)
        coded_end = block_start + block_len - 32

        if len(out) == 0:
            out.append(dec.bypass(8))

        while len(out) < coded_end:
            ps = len(out) & 3
            if dec.decode_bin(is_match, state * 4 + ps) == 0:
                # Literal
                prev_b = out[-1]
                p2 = prev_b >> 6
                lam = LIT_LAM_CTX[state]
                if lam < 3:
                    mb = out[-reps[0]]
                    m_hi = mb >> 4
                    hi = dec.decode_16(lit_mat_hi[lam][p2][m_hi], 6)
                    if hi == m_hi:
                        lo = dec.decode_16(lit_mat_lo[lam][mb & 15], 6)
                    else:
                        lo = dec.decode_16(lit_norm_lo[p2][ps][hi], 7)
                else:
                    hi = dec.decode_16(lit_norm_hi[p2][ps], 7)
                    lo = dec.decode_16(lit_norm_lo[p2][ps][hi], 7)
                out.append((hi << 4) | lo)
                state = NEXT_LIT[state]
            else:
                cmd = dec.decode_16(cmd_cdfs[state], 6)
                if cmd <= 6:
                    length = 2 + decode_ladder(dec, match_s1[cmd], match_e10, match_r2, match_e14, ps)
                    d1 = dec.decode_16(dist_d1[cmd], 7)
                    d2 = dec.decode_16(dist_d2[cmd], 7)
                    if cmd == 0:
                        dist = (d1 << 4) + d2 + 1
                    else:
                        kk = 4 * cmd + (d1 >> 2)
                        bval = dec.bypass(kk - 2)
                        dist = ((4 + (d1 & 3)) << (kk + 2)) + (bval << 4) + d2 + 1
                    reps = [dist, reps[0], reps[1], reps[2]]
                    state = 9 if state < 9 else 12
                elif cmd == 7:
                    length = 1
                    dist = reps[0]
                    state = 11 if state < 9 else 13
                elif cmd <= 11:
                    r = cmd - 8
                    length = 2 + dec.decode_16(rep_short[ps], 6)
                    dist = reps[r]
                    reps = [dist] + [reps[i] for i in range(4) if i != r]
                    state = 10 if state < 9 else 13
                else:
                    r = cmd - 12
                    length = 18 + decode_ladder(dec, rep_s1, rep_e10, rep_r2, rep_e14, ps)
                    dist = reps[r]
                    reps = [dist] + [reps[i] for i in range(4) if i != r]
                    state = 10 if state < 9 else 13

                if dist <= 0 or dist > len(out):
                    raise ValueError(f"Invalid dist={dist} at pos={len(out)}")
                if len(out) + length > coded_end:
                    raise ValueError(f"Match overrun: pos={len(out)} len={length} coded_end={coded_end}")
                for _ in range(length):
                    out.append(out[-dist])

        # Verify exact stream consumption & tail state invariant!
        if dec.idx != len(dec.words):
            raise ValueError(f"Unconsumed rANS words: idx={dec.idx} != {len(dec.words)}")
        for i in range(8):
            if (dec.st[i] >> 32) != 1:
                raise ValueError(f"rANS tail invariant failed on slot {i}: 0x{dec.st[i]:016x}")
            out.extend(struct.pack("<I", dec.st[i] & 0xFFFFFFFF))

    return bytes(out)


def main():
    rng = random.Random(12345)
    # Build diverse test corpus!
    spec_text = pathlib.Path(
        "/Users/user/.gemini/antigravity-cli/brain/4fe42c9e-dec1-4c79-83bc-0923b63759a2/scratch/SPEC.md"
    ).read_bytes()
    beatdrop_py = pathlib.Path("/Users/user/scripts/gravity_firmware/beatdrop.py").read_bytes()

    tests = [
        ("empty", b""),
        ("1B", b"X"),
        ("63B", b"A" * 63),
        ("64B_A", b"A" * 64),
        ("65B_A", b"A" * 65),
        ("100B_AB", b"AB" * 50),
        ("256B_pattern", (b"Hello, LZRAVEN clean-room world! " * 10)[:256]),
        ("1KB_low_ent", bytes(rng.choice(b"ABCDEFGH") for _ in range(1024))),
        ("4KB_mixed", bytes(rng.choice(b"0123456789abcdef") for _ in range(4096))),
        ("16KB_sparse_matches", b"".join(bytes([rng.randint(0, 255)]) * rng.randint(1, 50) for _ in range(800))[:16384]),
        ("65KB_SPEC.md", spec_text),
        ("115KB_beatdrop.py", beatdrop_py),
        ("600KB_multiblock_text", (beatdrop_py * 6)[:600000]),
        ("1.2MB_multiblock_mixed", (spec_text * 10 + os.urandom(100000) + beatdrop_py * 5)[:1200000]),
        ("2MB_far_repeats", (beatdrop_py + b"Z" * 100000 + spec_text) * 8),
    ]

    passed = 0
    for name, data in tests:
        comp = oracle.encode(data)
        dec = decode_lzraven(comp)
        ok = (dec == data)
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:24s} (orig={len(data):>8d}, comp={len(comp):>7d}, ratio={len(data)/max(len(comp),1):5.2f}x)")
        if not ok:
            # Find first diff
            for i in range(min(len(dec), len(data))):
                if dec[i] != data[i]:
                    print(f"    FIRST DIFF at {i}: got 0x{dec[i]:02x}, expected 0x{data[i]:02x}")
                    break
            sys.exit(1)
        passed += 1
    print(f"\nALL {passed}/{len(tests)} REAL APPLE-ENCODED STREAMS DECODED 100.000% BYTE-EXACTLY!")


if __name__ == "__main__":
    main()
