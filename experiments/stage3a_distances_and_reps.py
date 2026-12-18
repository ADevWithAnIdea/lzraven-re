#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3a: Probe distance formula (classes 0..6), rep slots (rep0..3), length ladder contexts, and adaptation rates."""

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from oracle.rans_craft import RansEncoder, wrap_stream


def encode_delta(enc: RansEncoder, delta: int):
    if delta == 0:
        enc.add_bypass(0, 5)
    elif delta > 0:
        v = (delta << 1) | 1
        nb = v.bit_length() - 1
        enc.add_bypass(nb, 5)
        enc.add_bypass(v & ((1 << nb) - 1), nb)
    else:
        v = ((-delta) << 1) | 0
        nb = v.bit_length() - 1
        enc.add_bypass(nb, 5)
        enc.add_bypass(v & ((1 << nb) - 1), nb)


# Build a 512 KiB raw block where EVERY 4-byte aligned (or any 4-byte) window is uniquely identifiable!
# Use a simple LFSR or multiplicative hash so every 4-byte sequence is unique!
def make_unique_block(size=524288):
    # Pack u32 counter i (little-endian) -> every 4-byte aligned offset i*4 has unique u32 = i!
    # Even better: hash u32 so even unaligned 4-byte windows are unique!
    out = bytearray(size)
    for i in range(0, size, 4):
        v = ((i // 4) * 2654435761) & 0xFFFFFFFF
        struct.pack_into("<I", out, i, v)
    return bytes(out)


RAW512 = make_unique_block(524288)
# Build reverse lookup for 4-byte chunks at any offset? Even simpler: check 4-byte value in RAW512 via .find()!
#Wait: for multi-block raw (up to 17 MiB), make blocks distinguishable by XORing block index into each u32!
def make_raw_blocks(n_blocks):
    hdr = struct.pack("<II", 0xECCA002B, 0)
    parts = [hdr]
    buf = bytearray()
    for bi in range(n_blocks):
        blk = bytearray(524288)
        base = bi * 131072
        for i in range(0, 524288, 4):
            v = ((base + (i // 4)) * 2654435761) & 0xFFFFFFFF
            struct.pack_into("<I", blk, i, v)
        b = bytes(blk)
        parts.append(struct.pack("<I", (len(b) << 12) | 1) + b)
        buf.extend(b)
    return b"".join(parts), bytes(buf)


def find_dist(hist: bytes, sample: bytes) -> int:
    """Find exact distance (len(hist) - pos) of 8-byte sample in hist."""
    idx = hist.rfind(sample[:8])
    if idx == -1:
        return -1
    return len(hist) - idx


def probe_distances():
    print("=== 1. Probing exact distance formula for classes c = 0..5 ===")
    # Use 34 raw blocks (17 MiB) for c=4,5, and 1 raw block for c=0..3!
    # Wait: let's test c=0..3 with 1 raw block (512 KiB) across ALL d1 in 0..15, d2 in 0..15, bypass=0..max!
    # Remember: in state 0, cmd c has cum:
    #   c=0: 0..4351, c=1: 4352..4607, c=2: 4608..4863, c=3: 4864..5119, c=4: 5120..5375, c=5: 5376..5631
    cmd_cums = [0, 4352, 4608, 4864, 5120, 5376]
    cmd_freqs = [4352, 256, 256, 256, 256, 256]

    raw1_prefix, raw1_hist = make_raw_blocks(1)
    raw3_prefix, raw3_hist = make_raw_blocks(3)   # 1.5 MiB
    raw35_prefix, raw35_hist = make_raw_blocks(35)  # 17.5 MiB

    term = struct.pack("<I", 0)

    def test_dist(c, d1, d2, nb, bval, raw_prefix, raw_hist):
        blk_len = 64  # coded_end = 32; match len = 32 -> v = 30 -> s1=11, rung2=4 (16*11-150+4=30)
        enc = RansEncoder(b"\x00" * 32)
        encode_delta(enc, blk_len)
        enc.add_sym(0, 8192)                # is_match=1
        enc.add_sym(cmd_cums[c], cmd_freqs[c])
        enc.add_sym(11 * 1024, 1024)        # len s1=11
        enc.add_sym(4 * 1024, 1024)         # rung2=4 -> len=32
        enc.add_sym(d1 * 1024, 1024)        # d1
        enc.add_sym(d2 * 1024, 1024)        # d2
        if nb > 0:
            enc.add_bypass(bval, nb)
        pl = enc.finish()
        buf = raw_prefix + struct.pack("<I", len(pl) << 12) + pl + term
        tot = len(raw_hist) + blk_len
        dec = oracle.decode(buf, tot + 64)
        if len(dec) != tot:
            return None
        written = dec[len(raw_hist):len(raw_hist) + 32]
        # Note: if dist < 8, written repeats with period dist!
        for d in range(1, 32):
            expected = (raw_hist[-d:] * (32 // d + 1))[:32]
            if written == expected:
                return d
        return find_dist(raw_hist, written)

    for c in range(6):
        if c <= 3:
            rp, rh = raw1_prefix, raw1_hist
        elif c == 4:
            rp, rh = raw3_prefix, raw3_hist
        else:
            rp, rh = raw35_prefix, raw35_hist
        print(f"\n--- Distance class c={c} ---")
        for d1 in [0, 1, 2, 3, 4, 5, 8, 12, 15]:
            found_row = []
            for nb in range(0, 26):
                d = test_dist(c, d1, 0, nb, 0, rp, rh)
                if d is not None:
                    d_d2_1 = test_dist(c, d1, 1, nb, 0, rp, rh)
                    d_b1 = test_dist(c, d1, 0, nb, 1, rp, rh) if nb > 0 else None
                    found_row.append((nb, d, d_d2_1, d_b1))
                    break
            if found_row:
                nb, d0, d1_val, db1 = found_row[0]
                print(f"  c={c} d1={d1:2d}: nb={nb:2d} | (d2=0,b=0)->dist={d0} | (d2=1,b=0)->dist={d1_val} (step={d1_val-d0 if d1_val else None}) | (d2=0,b=1)->dist={db1} (step={db1-d0 if db1 else None})")
            else:
                print(f"  c={c} d1={d1:2d}: out of raw_hist range ({len(rh)})")


def probe_16ary_upper_and_rates():
    print("\n=== 2. Verify 16-ary adaptation for j >= sym (s1=2, len=20 -> pos%4==0) ===")
    raw1_prefix, raw1_hist = make_raw_blocks(1)
    term = struct.pack("<I", 0)
    # Hit s1=2 (len=20, 20%4==0!) once, then probe j=0,1,2,3,14,15!
    for j in [0, 1, 2, 3, 4, 14, 15]:
        l2 = 18 + j if j <= 9 else (18 + 16 * 14 - 150 if j == 14 else 18 + 330)
        extra = [(500, 500), (500, 500)] if j == 14 else []
        blk_len = 32 + 20 + l2
        probe_v = j * 1024 + 500
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, blk_len)
            enc.add_sym(0, 8192)
            enc.add_sym(15360, 256)
            enc.add_sym(2 * 1024, 1024)  # hit s1=2!
            enc.add_sym(0, 8192)
            enc.add_sym(15360, 256)
            ps = enc.slot
            enc.add_sym(probe_v, 1)
            for sv, sf in extra:
                enc.add_sym(sv, sf)
            tail = bytearray(32)
            struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            pl = enc.finish()
            dec = oracle.decode(raw1_prefix + struct.pack("<I", len(pl) << 12) + pl + term, len(raw1_hist) + blk_len + 64)
            assert len(dec) == len(raw1_hist) + blk_len
            out_w, = struct.unpack_from("<I", dec, len(raw1_hist) + blk_len - 32 + ps * 4)
            outs.append(out_w)
        freq = (outs[1] - outs[0]) & 0xFFFFFFFF
        cum = (probe_v - outs[0]) & 0xFFFFFFFF
        cdf_j = cum + freq
        old = 1024 * (j + 1)
        target = 32 * (j + 1) if j < 2 else 16384 - 32 * (15 - j)
        pred = old + ((target - old) >> 6)
        print(f"  j={j:2d}: old={old:5d} new={cdf_j:5d} (delta={cdf_j-old:+4d}) pred_rate6={pred:5d} match={cdf_j==pred}")


def probe_rep_init_and_update():
    print("\n=== 3. Initial rep0..rep3 values and rep-slot rotation ===")
    raw1_prefix, raw1_hist = make_raw_blocks(1)
    term = struct.pack("<I", 0)
    # Test cmd 12, 13, 14, 15 (rep0..rep3 long) at fresh state after RAW512!
    for rslot in range(4):
        cmd = 12 + rslot
        enc = RansEncoder(b"\x00" * 32)
        encode_delta(enc, 64)
        enc.add_sym(0, 8192)
        enc.add_sym(15360 + rslot * 256, 256)
        enc.add_sym(10 * 1024, 1024)
        enc.add_sym(4 * 1024, 1024)  # len = 32
        pl = enc.finish()
        dec = oracle.decode(raw1_prefix + struct.pack("<I", len(pl) << 12) + pl + term, len(raw1_hist) + 128)
        if len(dec) == len(raw1_hist) + 64:
            written = dec[len(raw1_hist):len(raw1_hist) + 32]
            d = None
            for cand in range(1, 32):
                if written == (raw1_hist[-cand:] * (32 // cand + 1))[:32]:
                    d = cand
                    break
            print(f"  initial rep{rslot} (cmd {cmd}): dist={d}")
        else:
            print(f"  initial rep{rslot} (cmd {cmd}): REJECTED")


if __name__ == "__main__":
    probe_distances()
    probe_16ary_upper_and_rates()
    probe_rep_init_and_update()
