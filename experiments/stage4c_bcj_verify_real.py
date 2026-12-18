#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 4c: Verify x86 skip rule, ARM64 phase page boundary, and test full BCJ decoder on real ARM64 & x86-64 code."""

import pathlib
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from oracle.rans_craft import wrap_stream
from experiments.stage3m_verify_decoder_vs_oracle import (
    RansDecoder, LIT_LAM_CTX, NEXT_LIT, LIT_CMD_INIT, MAT_CMD_INIT, UNIFORM, make_cdf,
)


def run_raw_bcj(data: bytes, flags: int, prefix_blocks=None) -> bytes:
    blks = list(prefix_blocks or [])
    blks.append((flags | 1, data))
    total = sum(len(b) for _, b in blks)
    dec = oracle.decode(wrap_stream(blks), total + 64)
    assert len(dec) == total
    return dec[total - len(data):]


def probe_edge_cases():
    print("=== 1. x86 skip rule after non-matching E8 (E8 .. .. .. 01 followed by E8 at +1..+5) ===")
    for gap in range(1, 7):
        b = bytearray(b"\x90" * 64)
        b[0] = 0xE8
        b[4] = 0x01  # non-matching MSB for b[0]!
        b[gap] = 0xE8
        b[gap + 1:gap + 5] = bytes([0x00, 0x00, 0x10, 0x00])
        if gap == 4:
            # b[4] itself is E8 (still non-matching MSB for b[0]!)
            pass
        d = run_raw_bcj(bytes(b), 0x004)
        print(f"  2nd E8 at offset +{gap}: changed={d != b} got={d[:12].hex()}")

    print("\n=== 2. ARM64 ADRP page boundary with phase=1,2,3 around offset 4096 ===")
    for phase in range(4):
        fl = (phase << 10) | 0x002
        b = bytearray(8192)
        for off in [4092 + phase - 4, 4092 + phase, 4096 + phase]:
            if 0 <= off <= 8188:
                struct.pack_into("<I", b, off, 0x90000000)
        d = run_raw_bcj(bytes(b), fl)
        print(f"  phase={phase}:", end="")
        for off in [4092 + phase - 4, 4092 + phase, 4096 + phase]:
            if 0 <= off <= 8188:
                g, = struct.unpack_from("<I", d, off)
                imm21 = (((g >> 5) & 0x7FFFF) << 2) | ((g >> 29) & 3)
                if imm21 >= (1 << 20): imm21 -= (1 << 21)
                print(f"  off={off} (off>>12={off>>12})->imm21={imm21:+d}", end="")
        print()


def inverse_bcj_x86(buf: bytearray, block_start: int, block_len: int):
    if block_len < 64:
        return
    i = 0
    end = block_len - 4
    while i < end:
        op = buf[block_start + i]
        if op == 0xE8 or op == 0xE9:
            msb = buf[block_start + i + 4]
            if msb == 0x00 or msb == 0xFF:
                b1 = buf[block_start + i + 1]
                b2 = buf[block_start + i + 2]
                b3 = buf[block_start + i + 3]
                v25 = ((msb & 1) << 24) | (b1 << 16) | (b2 << 8) | b3
                pos = block_start + i + 1
                r25 = (v25 - pos) & 0x01FFFFFF
                if r25 & 0x01000000:
                    val = r25 | 0xFE000000
                else:
                    val = r25
                struct.pack_into("<I", buf, block_start + i + 1, val & 0xFFFFFFFF)
            i += 5  # Wait: updated based on probe_edge_cases!
        else:
            i += 1


def inverse_bcj_arm64(buf: bytearray, block_start: int, block_len: int, phase: int):
    if block_len < 64:
        return
    off = phase
    while off + 4 <= block_len:
        pos = block_start + off
        w, = struct.unpack_from("<I", buf, pos)
        if (w & 0xFC000000) == 0x94000000:
            top3 = w & 0x03800000
            if top3 == 0 or top3 == 0x03800000:
                v24 = ((w & 0x00FFFFFF) - (pos >> 2)) & 0x00FFFFFF
                imm26 = (v24 | 0x03000000) if (v24 & 0x00800000) else v24
                struct.pack_into("<I", buf, pos, 0x94000000 | imm26)
        elif (w & 0x9F000000) == 0x90000000:
            mid2 = (w >> 22) & 3
            if mid2 == 0 or mid2 == 3:
                v20 = (((w >> 29) & 3) << 18) | ((mid2 & 1) << 17) | ((w >> 5) & 0x1FFFF)
                r20 = (v20 - (pos >> 12)) & 0xFFFFF
                imm21 = (r20 | 0x100000) if (r20 & 0x80000) else r20
                immlo = imm21 & 3
                immhi = (imm21 >> 2) & 0x7FFFF
                nw = (w & 0x9F00001F) | (immlo << 29) | (immhi << 5)
                struct.pack_into("<I", buf, pos, nw)
        off += 4


def decode_lzraven_full(data: bytes, x86_skip_on_nonmatch: int = 5) -> bytes:
    if len(data) < 12:
        raise ValueError("Stream too short")
    magic, params = struct.unpack_from("<II", data, 0)
    if magic != 0xECCA002B or (params & 0x03FFFFFF) != 0:
        raise ValueError("Invalid stream header")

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
    seen_flags = []
    bcj_blocks = []  # (block_start, block_len, flags) — deferred until ALL blocks are decoded!
    while off + 4 <= len(data):
        bhdr, = struct.unpack_from("<I", data, off)
        off += 4
        if bhdr == 0:
            break
        psize = bhdr >> 12
        flags = bhdr & 0xFFF
        seen_flags.append(flags)
        payload = data[off:off + psize]
        off += psize

        block_start = len(out)
        if flags & 1:
            out.extend(payload)
            block_len = len(payload)
        else:
            dec = RansDecoder(payload)
            nb = dec.bypass(5)
            if nb == 0:
                delta = 0
            else:
                raw_v = (1 << nb) | dec.bypass(nb)
                mag = raw_v >> 1
                delta = mag if (raw_v & 1) else -mag
            block_len = prev_block_len + delta
            prev_block_len = block_len
            coded_end = block_start + block_len - 32
            if len(out) == 0:
                out.append(dec.bypass(8))
            while len(out) < coded_end:
                ps = len(out) & 3
                if dec.decode_bin(is_match, state * 4 + ps) == 0:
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
                    for _ in range(length):
                        out.append(out[-dist])
            for i in range(8):
                assert (dec.st[i] >> 32) == 1
                out.extend(struct.pack("<I", dec.st[i] & 0xFFFFFFFF))

        if flags & 6:
            bcj_blocks.append((block_start, block_len, flags))

    # Post-stream inverse BCJ pass over all flagged blocks!
    for block_start, block_len, flags in bcj_blocks:
        if flags & 4:
            if block_len >= 64:
                i = 0
                end = block_len - 4
                while i < end:
                    op = out[block_start + i]
                    if op == 0xE8 or op == 0xE9:
                        msb = out[block_start + i + 4]
                        if msb == 0x00 or msb == 0xFF:
                            v25 = ((msb & 1) << 24) | (out[block_start + i + 1] << 16) | (out[block_start + i + 2] << 8) | out[block_start + i + 3]
                            r25 = (v25 - (block_start + i + 1)) & 0x01FFFFFF
                            val = (r25 | 0xFE000000) if (r25 & 0x01000000) else r25
                            struct.pack_into("<I", out, block_start + i + 1, val & 0xFFFFFFFF)
                        i += 4
                    else:
                        i += 1
        if flags & 2:
            inverse_bcj_arm64(out, block_start, block_len, (flags >> 10) & 3)

    return bytes(out), seen_flags


def test_real_code():
    print("\n=== 3. Testing full BCJ decoder against Apple encoder on self-compiled LINKED ARM64 & x86-64 dylibs! ===")
    with tempfile.TemporaryDirectory() as td:
        c_src = pathlib.Path(td) / "code.c"
        lines = ["#include <stdint.h>\nvolatile uint64_t g_sink[256];\n"]
        for i in range(120):
            lines.append(f"__attribute__((noinline)) uint64_t f{i}(uint64_t x) {{ return g_sink[{i}] + x * {i+3}; }}\n")
        lines.append("uint64_t driver(uint64_t x) {\n  uint64_t s = x;\n")
        for r in range(12):
            for i in range(120):
                lines.append(f"  s ^= f{i}(s + {r * 100 + i});\n")
        lines.append("  return s;\n}\n")
        c_src.write_text("".join(lines))

        arm_so = pathlib.Path(td) / "code_arm64.dylib"
        x86_so = pathlib.Path(td) / "code_x86_64.dylib"
        subprocess.run(["clang", "-O1", "-target", "arm64-apple-macos14", "-shared", str(c_src), "-o", str(arm_so)], check=True)
        subprocess.run(["clang", "-O1", "-target", "x86_64-apple-macos14", "-shared", str(c_src), "-o", str(x86_so)], check=True)

        arm_bin = arm_so.read_bytes()
        x86_bin = x86_so.read_bytes()
        # Extract non-zero code slices & build >512KiB multi-block payloads!
        arm_big = (arm_bin * 16)[:700000]
        x86_big = (x86_bin * 16)[:700000]
        mixed = (arm_bin * 6)[:300000] + (x86_bin * 6)[:300000]

        cases = [
            ("arm64_phase0", arm_bin),
            ("arm64_phase1", b"\x01" + arm_bin),
            ("arm64_phase2", b"\x01\x02" + arm_bin),
            ("arm64_phase3", b"\x01\x02\x03" + arm_bin),
            ("arm64_700KB_multiblock", arm_big),
            ("arm64_700KB_phase3", b"\x11\x22\x33" + arm_big),
            ("x86_64_code", x86_bin),
            ("x86_64_700KB_multiblock", x86_big),
            ("mixed_arm64_x86_64", mixed),
        ]

        for name, data in cases:
            comp = oracle.encode(data)
            dec, flags_list = decode_lzraven_full(comp)
            ok = (dec == data)
            print(f"  [{'PASS' if ok else 'FAIL'}] {name:24s} (orig={len(data):>7d}, comp={len(comp):>6d}, flags={[f'0x{f:03x}' for f in flags_list]})")
            if not ok:
                for i in range(len(data)):
                    if dec[i] != data[i]:
                        print(f"    FIRST DIFF at {i} (0x{i:x}): got={dec[i:i+8].hex()} exp={data[i:i+8].hex()}")
                        break
                sys.exit(1)


if __name__ == "__main__":
    probe_edge_cases()
    test_real_code()
