#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3h: Probe literal model across depths 0..4, states 9..13, pos&7, prev2_byte, and exact 512-CDF layout."""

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


def update_cdf(cdf, sym, rate):
    out = list(cdf)
    for j in range(15):
        if j < sym:
            lo = 32 * (j + 1)
            out[j] = cdf[j] + ((lo - cdf[j]) >> rate)
        else:
            hi = 16384 - 32 * (15 - j)
            out[j] = cdf[j] - ((cdf[j] - hi) >> rate)
    out[15] = 16384
    return out


def sym_cf(cdf, s):
    lo = 0 if s == 0 else cdf[s - 1]
    return lo, cdf[s] - lo


UNIFORM = [1024 * (j + 1) for j in range(16)]
RAW512 = bytearray(524288)
for i in range(0, 524288, 4):
    struct.pack_into("<I", RAW512, i, ((i // 4) * 2654435761) & 0xFFFFFFFF)
# Make last 8 bytes of RAW512 all 0x55 so RAW512[-1] = 0x55, RAW512[-2] = 0x55, etc.
RAW512[-16:] = b"\x55" * 16
RAW512 = bytes(RAW512)
RAW1_PREFIX = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(RAW512) << 12) | 1) + RAW512
TERM = struct.pack("<I", 0)


def decode_raw(pl, blk_len):
    dec = oracle.decode(RAW1_PREFIX + struct.pack("<I", len(pl) << 12) + pl + TERM, 524288 + blk_len + 64)
    return dec[524288:] if len(dec) == 524288 + blk_len else b""


def main():
    # 1. Test literal depth d=0,1,2,3,4 vs state 0 (depth 4) using EXACT freqs!
    # Wait: to avoid ANY slot mismatch on lit0..lit_d, we only need exact freqs for:
    #   is_match=0 at state 0: (8192, 8192) -> updates to 7936
    #   lit0 hi=5, lo=5: (5120, 1024), (5120, 1024)
    #   rep0_short len=L: is_match=1 (0, 8192), cmd=8 (10240, 4352), s=(L-2)*1024, 1024
    #   Wait: after rep0_short, we emit d literals of 0x44 (different nibbles hi=4, lo=4 so they don't
    #   collide with hi=5 or with each other, except last one must be 0x55 so prev_byte=0x55 for probe!)
    #   Even simpler: keep ALL d literals = 0x55 with exact UNIFORM (5120, 1024) because each is at a DIFFERENT pos%4!
    #   Wait: for d=4, lit at depth 0 is at pos=1+L, lit at depth 1 is at 1+L+1, ..., lit at depth 3 is at 1+L+3,
    #   all 4 have DIFFERENT pos%4 AND DIFFERENT depth! So ALL of them are in 100% FRESH UNIFORM CDFs!
    #   AND their is_match[state][pos%4] are ALL in DIFFERENT states! So ALL are 100% FRESH (8192, 8192)!!
    print("=== 1. Comparing literal depth d=0..4 against state 0 (depth 4, pos%4=0, prev=0x55) ===")
    for d in range(5):
        L = ((3 - d) % 4) + 4  # 1 + L + d == 8 or 12 (0 mod 4!)
        rem = 32 - (1 + L + d + 1)
        for which in ["hi", "lo"]:
            # Note: for d=0 (matched lit), match_byte=0x55 (match_hi=5), so test h=5 (matched) AND h=6 (unmatched)!
            h_probe = 6 if (d == 0 and which == "lo") else 5
            # Wait: for lit0, use h_lit0 = h_probe so if lo_nib is shared, we see it!
            outs = []
            for tval in [0, 1]:
                enc = RansEncoder(b"\x00" * 32)
                encode_delta(enc, 64)
                # lit0 at pos=0 (state=0, depth=4, prev=0x55): write (h_probe, 5)
                enc.add_sym(8192, 8192)
                enc.add_sym(h_probe * 1024, 1024)
                enc.add_sym(5 * 1024, 1024)
                # rep0_short len=L (copies 0x55? Wait: rep0=1, so it copies lit0 = (h_probe, 5)!)
                # Make sure prev_byte for probe has same top 2 bits as 0x55 (0x55>>6 == 1, 0x65>>6 == 1!! BOTH are 1!)
                enc.add_sym(0, 8192)
                enc.add_sym(10240, 4352)
                enc.add_sym((L - 2) * 1024, 1024)
                # d literals of 0x55 (each at unique state & unique pos%4 -> 100% fresh uniform!)
                for _ in range(d):
                    enc.add_sym(8192, 8192)
                    enc.add_sym(5 * 1024, 1024)
                    enc.add_sym(5 * 1024, 1024)
                # Probe literal at depth d (pos%4 == 0, prev>>6 == 1):
                # Note: if d==4, state is back to 0 AND pos%4==0 -> is_match[0][0] was hit by lit0 -> p=7936!
                if d == 4:
                    enc.add_sym(7936, 16384 - 7936)
                else:
                    enc.add_sym(8192, 8192)
                if which == "hi":
                    ps = enc.slot; enc.add_sym(100, 1)
                    enc.add_sym(100, 900)
                else:
                    # For hi of probe: if d==4, hi CDF was hit by lit0! Use updated CDF!
                    if d == 4:
                        c_hi = update_cdf(UNIFORM, h_probe, 7)
                        enc.add_sym(*sym_cf(c_hi, h_probe))
                    else:
                        enc.add_sym(h_probe * 1024, 1024)
                    ps = enc.slot; enc.add_sym(100, 1)
                # Finish: rep0_long len=rem (last use of its 3 slots!)
                enc.add_sym(0, 4000); enc.add_sym(15500, 100); enc.add_sym((rem - 18) * 1024 + 100, 800)
                tail = bytearray(32)
                struct.pack_into("<I", tail, ps * 4, tval)
                enc.tail_words = struct.unpack("<8I", tail)
                dec = decode_raw(enc.finish(), 64)
                if not dec:
                    outs = None; break
                out_w, = struct.unpack_from("<I", dec, 32 + ps * 4)
                outs.append(out_w)
            f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
            print(f"  depth d={d} {which}_nib[0] (h={h_probe}) vs depth 4: freq={f} (1016=SHARED, 1024=SEPARATE)")

    # 2. Check if depth d=1, d=2, d=3 share hi_nib with each other, or are all 4 distinct!
    # Actually check depth 1 vs depth 2, depth 2 vs depth 3, depth 1 vs depth 3!
    # Wait: in a single block, after match1 (len=4 -> pos=4), lit_a (d=0), lit_b (d=1, pos=5, pos%4=1, write 0x55),
    # lit_c (d=2, pos=6), lit_d (d=3, pos=7), match2 (rep0_short len=L -> pos%4 = ...), then probe at depth d2 with pos%4=1!
    # Wait: first check what depth d=0..4 printed above!
    # Also test: does state 0 literal hi_nib depend on pos%8 (pos=0 vs pos=4 vs pos=8)?
    # Note: we ALREADY saw lit0 (pos=0) -> lit4 (pos=4) gave 1016! So pos&4 is IGNORED! Only pos&3 matters!
    # Also test: does state 0 literal hi_nib depend on prev2_byte (output[pos-2])?
    # Note: in stage3d, lit0 (pos=0, prev=0x55, prev2=RAW512[-2]=0xab) vs lit4 (pos=4, prev=0x55, prev2=0x00) STILL gave 1016!
    # So prev2_byte is IGNORED!
    # WAIT A SECOND! Look at the result of Test 1 above for d=0,1,2,3,4 on BOTH hi_nib and lo_nib!


if __name__ == "__main__":
    main()
