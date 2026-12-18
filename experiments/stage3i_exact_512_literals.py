#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3i: Surgical dimension probe of all 512 literal CDFs (every factor tested independently)."""

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from oracle.rans_craft import RansEncoder


def encode_delta(enc: RansEncoder, delta: int):
    v = (delta << 1) | 1
    nb = v.bit_length() - 1
    enc.add_bypass(nb, 5)
    enc.add_bypass(v & ((1 << nb) - 1), nb)


RAW512 = bytearray(524288)
for i in range(0, 524288, 4):
    struct.pack_into("<I", RAW512, i, ((i // 4) * 2654435761) & 0xFFFFFFFF)
RAW512[-16:] = b"\x55" * 16
RAW512 = bytes(RAW512)
PREFIX = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(RAW512) << 12) | 1) + RAW512
TERM = struct.pack("<I", 0)


def decode_raw(pl, blk_len):
    dec = oracle.decode(PREFIX + struct.pack("<I", len(pl) << 12) + pl + TERM, 524288 + blk_len + 64)
    return dec[524288:] if len(dec) == 524288 + blk_len else b""


def test_state0_lo_nib_pos():
    print("=== 1. State-0 (depth 4) lo_nib dependence on pos%4 (pos=0 vs 1, 2, 3, 4) ===")
    # lit0 at pos=0 (prev=0x55): write hi=5, lo=5.
    # Probe lit_k at pos=k (k=1,2,3,4), with prev=0x55 and hi=5!
    for k in [1, 2, 3, 4]:
        rem = 32 - (k + 1)
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, 64)
            # Emit k literals: lit0 = 0x55, lit1..lit_{k-1} = 0x55 (wait: use hi=4 for middle lits so only lit0 hits hi=5!)
            # Make sure lit_{k-1} = 0x45 (prev>>6 == 1, same as 0x55>>6 == 1, and hi=4 != 5!)
            enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            for _ in range(k - 1):
                enc.add_sym(8192, 8192); enc.add_sym(4 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            # Probe lit_k:
            enc.add_sym(7936 if k == 4 else 8192, (16384 - 7936) if k == 4 else 8192)
            # hi = 5 (note: if k==4, hi=5 was hit by lit0 -> freq 1016, use 5*1024+100 since last use of slot!)
            enc.add_sym(5 * 1024 + 100, 900)
            ps = enc.slot; enc.add_sym(100, 1)
            enc.add_sym(0, 4000); enc.add_sym(15500, 100)
            vl = rem - 18
            if vl <= 9:
                enc.add_sym(vl * 1024 + 100, 800)
            else:
                enc.add_sym(10 * 1024 + 100, 800); enc.add_sym((vl - 10) * 1024 + 100, 800)
            tail = bytearray(32)
            struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = decode_raw(enc.finish(), 64)
            if not dec:
                outs = None; break
            out_w, = struct.unpack_from("<I", dec, 32 + ps * 4)
            outs.append(out_w)
        f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
        print(f"  pos={k} (pos%4={k%4}): lo_nib[0] freq={f} (1016=SHARED with pos=0, 1024=SEPARATE)")


def test_state0_lo_nib_hi_bits():
    print("\n=== 2. State-0 (depth 4) lo_nib dependence on hi bits (flip bit 0,1,2,3 of hi=5) ===")
    for name, h2 in [("exact 5", 5), ("flip b0 (4)", 4), ("flip b1 (7)", 7), ("flip b2 (1)", 1), ("flip b3 (d)", 0xd)]:
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, 64)
            enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            for _ in range(3):
                enc.add_sym(8192, 8192); enc.add_sym(4 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            enc.add_sym(7936, 16384 - 7936)
            enc.add_sym(h2 * 1024 + 100, 800)
            ps = enc.slot; enc.add_sym(100, 1)
            enc.add_sym(0, 4000); enc.add_sym(15500, 100); enc.add_sym(9 * 1024 + 100, 800)
            tail = bytearray(32)
            struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = decode_raw(enc.finish(), 64)
            if not dec:
                outs = None; break
            out_w, = struct.unpack_from("<I", dec, 32 + ps * 4)
            outs.append(out_w)
        f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
        print(f"  {name:14s}: lo_nib[0] freq={f}")


def test_depth_pairwise_sharing():
    print("\n=== 3. Pairwise sharing between depths d1 and d2 (in {0_unmatched, 1, 2, 3, 4}) for hi_nib and lo_nib! ===")
    # To compare depth d1 vs depth d2 cleanly:
    #   Match 1 (rep0_short len=L1 -> lands so lit at depth d1 is at pos%4==0!)
    #   Emit d1 dummy lits (0x44), then TARGET lit at depth d1 (pos%4==0, prev=0x44 -> prev>>6=1, write 0x65: hi=6, lo=5!)
    #     Note: match_byte = 0x55 (from RAW512), so for d1=0, hi=6 != match_hi(5) -> UNMATCHED lo_nib!!
    #   Match 2 (rep0_short len=L2 -> lands so lit at depth d2 is at pos%4==0! Wait: rep0=1, so Match 2 copies 0x65!)
    #     0x65>>6 == 1 (SAME prev>>6=1 as 0x44!!), AND match_byte for d2=0 is 0x65 (match_hi=6), so if d2=0
    #     we must avoid hi==match_hi! Just emit 1 byte 0x44? No, use a fresh match to RAW512 (0x55) so match_byte=0x55!
    # Wait: even simpler! To test depth d=0 (unmatched lo_nib) vs depth 4 (state 0 lo_nib):
    #   lit0 at pos=0 (state 0, prev=0x55): write 0x65 (hi=6, lo=5).
    #   fresh match c=0 dist=10 len=7 -> copies 0x55 x7 from RAW512[-10..-4]! Now pos=8 (pos%4=0), prev=0x55, match_byte=0x55!
    #   Probe lit at pos=8 (depth 0!): hi=6 (!= match_hi 5!), PROBE lo_nib[0]!
    #   If depth 0 unmatched lo_nib shares with state 0 lo_nib -> freq=1016! If separate -> 1024!
    outs = []
    for tval in [0, 1]:
        enc = RansEncoder(b"\x00" * 32)
        encode_delta(enc, 64)
        enc.add_sym(8192, 8192); enc.add_sym(6 * 1024, 1024); enc.add_sym(5 * 1024, 1024)  # lit0 = 0x65
        # fresh match c=0 dist=10 (d1=0, d2=9), len=7 (s1=5) -> pos=8, prev=0x55, match_byte=0x55!
        enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(5 * 1024, 1024)
        enc.add_sym(0, 1024); enc.add_sym(9 * 1024, 1024)
        # Probe lit at pos=8 (depth 0): hi=6 (!=5), PROBE lo_nib[0]!
        enc.add_sym(8192, 8192); enc.add_sym(6 * 1024 + 100, 900)
        ps = enc.slot; enc.add_sym(100, 1)
        # Finish: rep0_long len=23 (s1=5)
        enc.add_sym(0, 4000); enc.add_sym(15500, 100); enc.add_sym(5 * 1024 + 100, 800)
        tail = bytearray(32)
        struct.pack_into("<I", tail, ps * 4, tval)
        enc.tail_words = struct.unpack("<8I", tail)
        dec = decode_raw(enc.finish(), 64)
        if not dec:
            outs = None; break
        out_w, = struct.unpack_from("<I", dec, 32 + ps * 4)
        outs.append(out_w)
    f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
    print(f"  depth 0 (unmatched lo_nib, h=6!=m_hi=5) vs depth 4 (state 0): freq={f} (1016=SHARED, 1024=SEPARATE)")

    # Now test why depth 1 & depth 2 lo_nib were 1024 in stage3h!!
    # Wait: in stage3h, for d=1:
    #   lit0 = 0x55 (at pos=0, state=0, depth=4)
    #   rep0_short len=6 -> pos=7 (state=match, depth=0)
    #   lit_a = 0x55 (at pos=7, depth=0) -> state transitions to depth 1!
    #   probe lit (at pos=8, depth=1) -> WHY DID IT GIVE 1024?!
    # TEST: Does depth 1 lo_nib depend on `pos&3`, `prev>>6`, `hi`? Let's check depth 1 vs depth 1!
    # Also test: after 1 literal at depth 1, what is the RATE of depth 1 hi_nib and lo_nib?!
    # Let's check depth 1 vs depth 1, depth 2 vs depth 2, depth 1 vs depth 2, depth 1 vs depth 0(unmatched)!
    for d1, d2 in [(0, 1), (1, 1), (1, 2), (2, 2), (2, 3), (0, 2), (0, 3)]:
        # Match 1 (fresh dist=10, len=L1) -> d1 dummy lits -> TARGET lit (hi=6, lo=5) at pos%4==0!
        # Match 2 (fresh dist=10+..., len=L2) -> d2 dummy lits -> PROBE lit (hi=6, probe lo[0] or probe hi[0]) at pos%4==0!
        # Wait: keep total symbols small! Use rep0_short instead of fresh match for Match 2!
        # Since RAW512[-16:] = 0x55*16, if Match 1 is fresh dist=12 len=L1 (copies 0x55), and dummy lits are 0x55,
        # and TARGET lit is 0x65 (hi=6, lo=5), then Match 2 (rep0_short, still dist=12!) copies 0x55!
        # Wait: if L1 + d1 + 1 <= 12, then dist=12 STILL points into RAW512 (0x55)!
        L1 = ((4 - d1) % 4) + 4  # L1 + d1 == 8 (0 mod 4!) -> target at pos = 8 (pos%4=0)
        # After target (pos=9): want 9 + L2 + d2 == 0 mod 4 -> L2 = (3 - d2) % 4 + 4 (so 9+L2+d2 = 16 or 20!)
        L2 = ((3 - d2) % 4) + 4
        # Check dist=16 -> Match 2 starts at pos=9, copies from pos-16 = -7 (inside RAW512[-16:] = 0x55!),
        # length L2 <= 7 -> ends at -7+7 = 0 -> ALL 0x55 AND match_byte is 0x55!!
        for which in ["hi", "lo"]:
            if (d1 == 0 or d2 == 0) and which == "hi":
                continue
            blk = 64
            pos_after_probe = L1 + d1 + 1 + L2 + d2 + 1
            rem = 32 - pos_after_probe
            if rem < 18:
                blk = 96
                rem = 64 - pos_after_probe
            outs = []
            for tval in [0, 1]:
                enc = RansEncoder(b"\x00" * 32)
                encode_delta(enc, blk)
                # Match 1: fresh c=0, dist=16 (d1_s=0, d2_s=15), len=L1 (s1=L1-2)
                enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym((L1 - 2) * 1024, 1024)
                enc.add_sym(0, 1024); enc.add_sym(15 * 1024, 1024)
                # d1 dummy lits of 0x55 (Wait: if d1>=1, each at unique state/pos%4 -> fresh!)
                for _ in range(d1):
                    enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
                # TARGET lit at depth d1, pos%4=0, prev=0x55: write 0x65 (hi=6, lo=5)
                enc.add_sym(8192, 8192); enc.add_sym(6 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
                # Match 2: rep0_short (cmd=8)!
                # Wait: cmd=8 cum depends on state (lit vs mat): after TARGET lit, we are in a LIT state!
                # Wait: in lit_state_count, cmd=8 is [10240, 14592) (freq=4352)!
                enc.add_sym(0, 8192); enc.add_sym(10240, 4352); enc.add_sym((L2 - 2) * 1024, 1024)
                # d2 dummy lits of 0x55:
                # CAREFUL: if d2 > 0 and d1 > 0, dummy lits at depth 0..min(d1,d2)-1 hit the SAME state/pos%4 as before?!
                # Check pos%4 of dummy lit i (0..d-1):
                #   in run 1: pos = L1 + i -> (L1 + i) % 4 = (-d1 + i) % 4
                #   in run 2: pos = 9 + L2 + i -> (1 + L2 + i) % 4 = (-d2 + i) % 4
                #   If d1 == d2, dummy lit i has the SAME (depth, pos%4), so is_match & hi/lo adapted once!
                #   Wait: is_match adapted 8192->7936 (diff=256), hi/lo adapted by ~8.
                #   Let's just use exact updated freqs when d1 == d2!
                for di in range(d2):
                    if d1 == d2:
                        enc.add_sym(7936, 16384 - 7936)
                        # Rate is 6 for matched hi/lo (di==0, match_byte=0x55 -> hi=5==m_hi!), 7 for normal!
                        rate = 6 if di == 0 else 7
                        c = [1024 * (j + 1) for j in range(16)]
                        for j in range(15):
                            if j < 5: c[j] += (32 * (j + 1) - c[j]) >> rate
                            else: c[j] -= (c[j] - (16384 - 32 * (15 - j))) >> rate
                        enc.add_sym(c[4], c[5] - c[4])
                        enc.add_sym(c[4], c[5] - c[4])
                    else:
                        enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
                # PROBE lit at depth d2, pos%4=0, prev=0x55:
                if d1 == d2:
                    enc.add_sym(7936, 16384 - 7936)
                else:
                    enc.add_sym(8192, 8192)
                if which == "hi":
                    ps = enc.slot; enc.add_sym(100, 1); enc.add_sym(100, 900)
                else:
                    enc.add_sym(6 * 1024 + 100, 800)
                    ps = enc.slot; enc.add_sym(100, 1)
                # Finish: rep0_long len=rem
                enc.add_sym(0, 4000); enc.add_sym(15500, 100)
                vl = rem - 18
                if vl <= 9:
                    enc.add_sym(vl * 1024 + 100, 800)
                elif vl <= 25:
                    enc.add_sym(10 * 1024 + 100, 800); enc.add_sym((vl - 10) * 1024 + 100, 800)
                else:
                    enc.add_sym(11 * 1024 + 100, 800); enc.add_sym((vl - 26) * 1024 + 100, 800)
                tail = bytearray(32)
                struct.pack_into("<I", tail, ps * 4, tval)
                enc.tail_words = struct.unpack("<8I", tail)
                dec = decode_raw(enc.finish(), blk)
                if not dec:
                    outs = None; break
                out_w, = struct.unpack_from("<I", dec, blk - 32 + ps * 4)
                outs.append(out_w)
            f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
            print(f"  d1={d1} -> d2={d2} {which}_nib[0]: freq={f}")


if __name__ == "__main__":
    test_state0_lo_nib_pos()
    test_state0_lo_nib_hi_bits()
    test_depth_pairwise_sharing()
