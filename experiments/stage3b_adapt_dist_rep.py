#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3b: Nail down exact 16-ary & binary adaptation formulas, distance bypasses, rep rotation, and state machine."""

import json
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from oracle.rans_craft import RansEncoder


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


def make_raw_block(size=524288):
    out = bytearray(size)
    for i in range(0, size, 4):
        v = ((i // 4) * 2654435761) & 0xFFFFFFFF
        struct.pack_into("<I", out, i, v)
    return bytes(out)


RAW512 = make_raw_block(524288)
RAW1_PREFIX = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(RAW512) << 12) | 1) + RAW512
TERM = struct.pack("<I", 0)


def decode_after_raw(pl: bytes, blk_len: int) -> bytes:
    buf = RAW1_PREFIX + struct.pack("<I", len(pl) << 12) + pl + TERM
    dec = oracle.decode(buf, 524288 + blk_len + 64)
    if len(dec) != 524288 + blk_len:
        return b""
    return dec[524288:]


def test_16ary_multi_hit():
    print("=== 1. Multi-hit 16-ary adaptation test (exact rounding & clamp formula) ===")
    # Hit s1=2 (len=20, pos%4==0) N times in a row, tracking exact CDF after each hit!
    # Wait: after hit 1 (state 0 -> match), hit 2..N are in match state, all using cmd=12 (rep0_long)!
    # We must track cmd=12 CDF and is_match[state][0] too? No, as long as we keep N small or
    # track the exact updated CDFs! Let's simulate our candidate formulas and verify against oracle!
    def update_cdf(cdf, sym, rate, mode):
        out = list(cdf)
        for j in range(15):
            if j < sym:
                lo = 32 * (j + 1)
                if mode == "sub_neg":
                    out[j] = cdf[j] + ((lo - cdf[j]) >> rate)
                elif mode == "target_plus_mask":
                    out[j] = cdf[j] + ((lo - cdf[j]) >> rate)
                elif mode == "floor_sym":
                    out[j] = cdf[j] + ((lo - cdf[j]) >> rate)
            else:
                hi = 16384 - 32 * (15 - j)
                if mode == "sub_neg":
                    # cdf[j] -= (cdf[j] - hi) >> rate   (equiv to ceil((hi - cdf[j]) / 2^rate)!)
                    out[j] = cdf[j] - ((cdf[j] - hi) >> rate)
                elif mode == "target_plus_mask":
                    # (hi + (1<<rate) - 1 - cdf[j]) >> rate  == ceil((hi - cdf[j]) / 2^rate)!
                    out[j] = cdf[j] + ((hi + (1 << rate) - 1 - cdf[j]) >> rate)
                elif mode == "target_plus_32":
                    # AV1/Daala style: hi_eff = 16384 - 32*(15-j) + 32 = 16384 - 32*(14-j)
                    # Wait: check (hi + 32 - cdf[j]) >> rate!
                    out[j] = cdf[j] + ((hi + 32 - cdf[j]) >> rate)
                elif mode == "target_plus_63_hi_only":
                    out[j] = cdf[j] + ((hi + 63 - cdf[j]) >> rate)
        out[15] = 16384
        return out

    # Let's measure the REAL oracle CDF after 2 hits of s1=2 (using exact freqs from hit 1)!
    # Hit 1: s1=2 (len=20)
    # Hit 2: s1=2 (len=20)
    # Hit 3 (probe): s1=j (len=18+j) for j=0,1,2,3,4,14!
    # Wait: for hit 1, 2 we also update is_match and cmd12!
    # Let's just check what oracle produces at hit 3 for j=0,1,2,3,4,14!
    # Wait: hit 1 (3 syms), hit 2 (3 syms), hit 3 (is_match, cmd12, probe) = 9 syms total!
    # Slot 2 (hit 1 is_match) is reused by hit 3 cmd12, so we only need approx valid freqs on earlier syms
    # (no renorm happens in 2 symbols per slot because 33 + 14 + 14 = 61 < 64 bits!).
    # Wait: 33 + 14 + 14 = 61 < 64 ONLY IF freq >= 1! With freq=256 (6 bits) + freq=8192 (1 bit) = 40 bits!
    # So ZERO renorm happens in slots 0..7 as long as we use real-ish freqs (256, 1024, 8192)!
    cdf_after_1 = update_cdf([1024 * (j + 1) for j in range(16)], 2, 6, "sub_neg")
    for j in [0, 1, 2, 3, 4, 14]:
        l3 = 18 + j if j <= 9 else 18 + 16 * 14 - 150
        extra = [(500, 500), (500, 500)] if j == 14 else []
        blk_len = 32 + 20 + 20 + l3
        probe_v = (cdf_after_1[j - 1] if j > 0 else 0) + 200
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, blk_len)
            # Hit 1
            enc.add_sym(0, 8192)
            enc.add_sym(15360, 256)
            enc.add_sym(2048, 1024)
            # Hit 2
            enc.add_sym(0, 8192)
            enc.add_sym(15360, 256)
            enc.add_sym(cdf_after_1[1], cdf_after_1[2] - cdf_after_1[1])
            # Hit 3 (probe!)
            enc.add_sym(0, 8192)
            enc.add_sym(15360, 256)
            ps = enc.slot
            enc.add_sym(probe_v, 1)
            for sv, sf in extra:
                enc.add_sym(sv, sf)
            tail = bytearray(32)
            struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = decode_after_raw(enc.finish(), blk_len)
            assert dec, f"failed j={j}"
            out_w, = struct.unpack_from("<I", dec, blk_len - 32 + ps * 4)
            outs.append(out_w)
        freq = (outs[1] - outs[0]) & 0xFFFFFFFF
        cum = (probe_v - outs[0]) & 0xFFFFFFFF
        actual = cum + freq
        p_sub_neg = update_cdf(cdf_after_1, 2, 6, "sub_neg")[j]
        p_plus32 = update_cdf(cdf_after_1, 2, 6, "target_plus_32")[j]
        print(f"  after 2 hits of s1=2, j={j:2d}: actual={actual:5d} | sub_neg/ceil={p_sub_neg:5d} ({actual==p_sub_neg}) | +32={p_plus32:5d} ({actual==p_plus32})")


def test_distance_bypasses_and_c0():
    print("\n=== 2. Verify distance bypass formula (c=0..3, bypass values) ===")
    cmd_cums = [0, 4352, 4608, 4864]
    cmd_freqs = [4352, 256, 256, 256]

    # Test c=0: confirm NO bypass slot is consumed (slot 6 after d2 is NOT touched!)
    enc = RansEncoder(bytes(range(32)))
    encode_delta(enc, 64)
    enc.add_sym(0, 8192)           # slot 2: is_match=1
    enc.add_sym(0, 4352)           # slot 3: cmd=0
    enc.add_sym(11 * 1024, 1024)   # slot 4: s1=11
    enc.add_sym(4 * 1024, 1024)    # slot 5: rung2=4 -> len=32
    enc.add_sym(3 * 1024, 1024)    # slot 6: d1=3
    enc.add_sym(5 * 1024, 1024)    # slot 7: d2=5 -> dist = 3*16 + 5 + 1 = 54
    dec = decode_after_raw(enc.finish(), 64)
    assert dec, "c=0 failed"
    expected_bytes = RAW512[524288 - 54:524288 - 54 + 32]
    print(f"  c=0 (d1=3, d2=5): dist=54 match={dec[:32]==expected_bytes}, tail_exact={dec[32:]==bytes(range(32))}")

    # Test c=1, 2, 3 with non-zero bypass values AND verify tail_exact (proves EXACT nb bits consumed!)
    for c, d1, d2, bval in [
        (1, 0, 5, 3),    # kk=4, nb=2, dist = (4<<6) + (3<<4) + 5 + 1 = 256 + 48 + 6 = 310
        (1, 4, 7, 5),    # kk=5, nb=3, dist = (4<<7) + (5<<4) + 7 + 1 = 512 + 80 + 8 = 600
        (1, 15, 11, 29), # kk=7, nb=5, dist = (7<<9) + (29<<4) + 11 + 1 = 3584 + 464 + 12 = 4060
        (2, 1, 9, 45),   # kk=8, nb=6, dist = (5<<10) + (45<<4) + 9 + 1 = 5120 + 720 + 10 = 5850
        (2, 13, 3, 200), # kk=11, nb=9, dist = (5<<13) + (200<<4) + 3 + 1 = 40960 + 3200 + 4 = 44164
        (3, 2, 14, 777), # kk=12, nb=10, dist = (6<<14) + (777<<4) + 14 + 1 = 98304 + 12432 + 15 = 110751
        (3, 9, 2, 5000), # kk=14, nb=12, dist = (5<<16) + (5000<<4) + 2 + 1 = 327680 + 80000 + 3 = 407683
    ]:
        kk = 4 * c + (d1 >> 2)
        nb = kk - 2
        pred_dist = ((4 + (d1 & 3)) << (kk + 2)) + (bval << 4) + d2 + 1
        enc = RansEncoder(bytes(range(32)))
        encode_delta(enc, 64)
        enc.add_sym(0, 8192)
        enc.add_sym(cmd_cums[c], cmd_freqs[c])
        enc.add_sym(11 * 1024, 1024)
        enc.add_sym(4 * 1024, 1024)
        enc.add_sym(d1 * 1024, 1024)
        enc.add_sym(d2 * 1024, 1024)
        enc.add_bypass(bval, nb)
        dec = decode_after_raw(enc.finish(), 64)
        assert dec, f"failed c={c} d1={d1}"
        expected = RAW512[524288 - pred_dist:524288 - pred_dist + 32]
        print(f"  c={c} d1={d1:2d} d2={d2:2d} nb={nb:2d} bval={bval:4d}: pred={pred_dist:6d} bytes_ok={dec[:32]==expected} tail_ok={dec[32:]==bytes(range(32))}")


def test_rep_rotation():
    print("\n=== 3. Verify rep0..rep3 slot rotation on fresh match and rep_k ===")
    # Start with fresh matches of dist 10, 20, 30, 40 (all c=0, len=2 -> s1=0):
    # Wait: after fresh matches 10, 20, 30, 40 -> rep should be [40, 30, 20, 10]!
    # Then emit rep2 (cmd=10, s=0 -> len=2): should copy dist=20, and rep should become [20, 40, 30, 10]!
    # Then check rep0, rep1, rep2, rep3 by emitting rep0..3!
    # Wait: just test 1 fresh match (dist=10), 2nd fresh match (dist=20), 3rd (dist=30), 4th (dist=40),
    # then probe rep0, rep1, rep2, rep3 (cmd 12, 13, 14, 15, len=18)!
    for probe_r in range(4):
        blk_len = 32 + 2 + 2 + 2 + 2 + 18 + 20  # 76 -> let's do 4 fresh (len=2) + 1 rep_r (len=18) + 1 rep0..3 (len=18)
        # Wait: simplify! Just do 4 fresh matches of len=2 (total 8 bytes), then 1 rep_r of len=24 (total 32 bytes -> blk_len=64)!
        enc = RansEncoder(b"\x00" * 32)
        encode_delta(enc, 64)
        # Keep track of rough valid intervals (c=0 is always [0..4351] in both lit and mat states!)
        for dist in [10, 20, 30, 40]:
            d1 = (dist - 1) >> 4
            d2 = (dist - 1) & 15
            enc.add_sym(0, 8192)       # is_match = 1
            enc.add_sym(0, 4352)       # cmd = 0 (fresh)
            enc.add_sym(0, 1024)       # len s1 = 0 -> len = 2
            enc.add_sym(d1 * 1024 + 50, 900)
            enc.add_sym(d2 * 1024 + 50, 900)
        # Now emit rep_{probe_r} long (cmd 12+probe_r) of len=24 (s1=6 -> 18+6=24)!
        enc.add_sym(0, 8192)
        enc.add_sym(15360 + probe_r * 256 + 100, 100)
        enc.add_sym(6 * 1024 + 100, 900)
        dec = decode_after_raw(enc.finish(), 64)
        assert dec, f"rep probe {probe_r} failed"
        written = dec[8:32]
        # Find dist from pos = 524288 + 8!
        full = RAW512 + dec[:8]
        d = None
        for cand in [10, 20, 30, 40, 1]:
            if written[:8] == full[-cand:-cand + 8] if cand >= 8 else False:
                d = cand
        print(f"  After fresh [10,20,30,40], rep{probe_r} -> dist={d}")

    # Now test rep2 (dist=20) followed by rep0..rep3!
    for probe_r in range(4):
        blk_len = 32 + 8 + 2 + 22  # 64
        enc = RansEncoder(b"\x00" * 32)
        encode_delta(enc, blk_len)
        for dist in [10, 20, 30, 40]:
            d1 = (dist - 1) >> 4
            d2 = (dist - 1) & 15
            enc.add_sym(0, 8192)
            enc.add_sym(0, 4352)
            enc.add_sym(0, 1024)
            enc.add_sym(d1 * 1024 + 50, 900)
            enc.add_sym(d2 * 1024 + 50, 900)
        # Emit rep2_short (cmd 10) of len=2 (s=0)
        enc.add_sym(0, 8192)
        enc.add_sym(14848 + 100, 100)  # cmd 10 in match state!
        enc.add_sym(500, 500)          # s = 0 -> len = 2
        # Emit rep_{probe_r}_long of len=22 (s1=4)
        enc.add_sym(0, 8192)
        enc.add_sym(15360 + probe_r * 256 + 100, 100)
        enc.add_sym(4 * 1024 + 100, 900)
        dec = decode_after_raw(enc.finish(), blk_len)
        assert dec, f"rep2 rotation probe {probe_r} failed"
        written = dec[10:32]
        full = RAW512 + dec[:10]
        d = None
        for cand in [10, 20, 30, 40]:
            if written[:8] == full[-cand:-cand + 8]:
                d = cand
        print(f"  After fresh [10,20,30,40] then rep2(20), rep{probe_r} -> dist={d}")


if __name__ == "__main__":
    test_16ary_multi_hit()
    test_distance_bypasses_and_c0()
    test_rep_rotation()
