#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3j: Verify exact matched_hi / matched_lo / normal_hi sharing across depths d=0,1,2,3,4."""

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
            out[j] = cdf[j] + ((32 * (j + 1) - cdf[j]) >> rate)
        else:
            out[j] = cdf[j] - ((cdf[j] - (16384 - 32 * (15 - j))) >> rate)
    out[15] = 16384
    return out


def sym_cf(cdf, s):
    lo = 0 if s == 0 else cdf[s - 1]
    return lo, cdf[s] - lo


UNIFORM = [1024 * (j + 1) for j in range(16)]
RAW512 = bytearray(524288)
for i in range(0, 524288, 4):
    struct.pack_into("<I", RAW512, i, ((i // 4) * 2654435761) & 0xFFFFFFFF)
RAW512[-64:] = b"\x55" * 64
RAW512 = bytes(RAW512)
PREFIX = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(RAW512) << 12) | 1) + RAW512
TERM = struct.pack("<I", 0)


def decode_raw(pl, blk):
    dec = oracle.decode(PREFIX + struct.pack("<I", len(pl) << 12) + pl + TERM, 524288 + blk + 64)
    return dec[524288:] if len(dec) == 524288 + blk else b""


def test_hi_lo_between_depths():
    # Compare depth d1 vs depth d2 for hi_nib AND matched lo_nib (h=5 == match_hi=5, prev=0x55, pos%4==0)!
    # Use a CLEAN 2-run block:
    #   Run 1: Match 1 (fresh dist=32, len=L1 -> L1+d1 == 8, pos%4==0)
    #          d1 dummy lits of 0x44 (prev>>6 == 1, h=4 != match_hi 5 -> doesn't touch matched_lo[5] or hi(5)!)
    #          TARGET lit at depth d1, pos=8: write 0x55 (h=5 == match_hi 5, l=5)!
    #   Run 2: Match 2 (rep0_short, dist=32, len=L2 -> 9+L2+d2 == 16 or 20, pos%4==0)
    #          d2 dummy lits of 0x44
    #          PROBE lit at depth d2, pos%4=0: probe hi_nib[0] OR probe lo_nib[0] (with h=5 == match_hi 5)!
    # WAIT: make sure we use exact frequencies for ALL symbols before the probe!
    # Wait: what is the ONLY thing that could be shared between Run 1's dummy lits and Run 2's dummy lits?
    #   If d1 > 0 and d2 > 0, dummy lit i=0..min(d1,d2)-1 would hit the same depth!
    #   Make dummy lits in Run 1 = 0x00 (prev>>6=0, h=0, l=0) and dummy lits in Run 2 = 0x88 (prev>>6=2, h=8, l=8)
    #   EXCEPT the last dummy lit before TARGET/PROBE must be 0x44 (so prev>>6=1)!
    #   Even simpler: just test d=0 vs d=1, d=0 vs d=2, d=1 vs d=2, d=1 vs d=1, d=2 vs d=2, d=3 vs d=4!
    #   Let's first test SINGLE-MATCH blocks (only 1 match, NO Run 2!) where:
    #   - Lit A at depth 0 (pos=4) writes 0x55 (h=5, l=5, prev=0x55, match=0x55)
    #   - Lit B at depth 1 (pos=5) PROBES hi_nib[0] or lo_nib[0] (h=5, prev=0x55, match=0x55)!
    #   - Lit C at depth 2 (pos=6) PROBES hi_nib[0] or lo_nib[0] (h=5, prev=0x55, match=0x55)!
    #   WAIT A SECOND!! GENIUS!!
    #   Since matched_hi and matched_lo DO NOT DEPEND ON pos%4 (we ALREADY proved that in stage3g!),
    #   we can just emit Match 1 (len=4, dist=32 -> match_byte is ALWAYS 0x55!), then:
    #     d=0 lit (writes 0x55 -> hits matched_hi[prev>>6=1][m_hi=5] AND matched_lo[m_lo=5]!),
    #     d=1 lit (PROBE hi_nib[0] and lo_nib[0] right on the very next byte!!),
    #     d=2 lit (PROBE hi_nib[0] and lo_nib[0] right after that!!)!
    #   ZERO slot wraparound! 100% FRESH CDFs! Takes 10 lines of code!!
    print("=== 1. Within a single literal run after Match(dist=32, len=4, all 0x55): ===")
    print("   Does d=1 share matched_hi / matched_lo with d=0? Does d=2 share with d=0/d=1?")
    for probe_d in [0, 1, 2, 3]:
        for which in ["hi", "lo"]:
            outs = []
            for tval in [0, 1]:
                enc = RansEncoder(b"\x00" * 32)
                encode_delta(enc, 64)
                # Match 1: fresh c=0, dist=32 (d1=1, d2=15), len=4 (s1=2) -> writes 4x 0x55, rep0=32!
                enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2 * 1024, 1024)
                enc.add_sym(1 * 1024, 1024); enc.add_sym(15 * 1024, 1024)
                # Emit probe_d literals of 0x55!
                # Wait: if d=1 shares with d=0, then d=1's hi/lo CDF was updated by d=0!
                # For probe_d=1, d=0 is fresh uniform; for probe_d=2, d=1 might be updated if shared!
                # First test probe_d=0, 1 (100% fresh before probe!), and for probe_d=2, make d=0 write 0x44 (h=4!=5)
                # or 0x55!
                for di in range(probe_d):
                    enc.add_sym(8192, 8192)
                    # Note: if probe_d==2 and d=0/d=1 share, d=1 uses updated CDF; we'll test both!
                    enc.add_sym(5 * 1024, 1024)
                    enc.add_sym(5 * 1024, 1024)
                # PROBE at depth probe_d:
                enc.add_sym(8192, 8192)
                if which == "hi":
                    ps = enc.slot; enc.add_sym(100, 1); enc.add_sym(100, 900)
                else:
                    enc.add_sym(5 * 1024 + 100, 800)
                    ps = enc.slot; enc.add_sym(100, 1)
                rem = 32 - (4 + probe_d + 1)
                enc.add_sym(0, 4000); enc.add_sym(15500, 100)
                vl = rem - 18
                enc.add_sym(vl * 1024 + 100, 800)
                tail = bytearray(32); struct.pack_into("<I", tail, ps * 4, tval)
                enc.tail_words = struct.unpack("<8I", tail)
                dec = decode_raw(enc.finish(), 64)
                if not dec: outs = None; break
                outs.append(struct.unpack_from("<I", dec, 32 + ps * 4)[0])
            f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
            print(f"  probe_d={probe_d} {which}_nib[0] (after {probe_d}x 0x55): freq={f} (1008=rate6 SHARED, 1016=rate7 SHARED, 1024=SEPARATE!)")

    # 2. Check if d=1 and d=2 use matched_hi[prev>>6][match>>4] and matched_lo[match&15], AND their rate (6 vs 7)!
    # Test d=1 (with d=0 writing 0x44 so d=0 doesn't touch h=5 or lo=5? Wait: d=0 has match=0x55, so d=0 hits matched_hi[1][5]!)
    # Instead: test d=1 vs d=2 directly!
    # Also test: what if d=0 writes 0x55, d=1 writes 0x44 (or probes with different match_byte)?
    # Even simpler: check what happens at d=1 when match_byte changes (put 0x55 at offset -32, 0xaa at offset -31)!
    print("\n=== 2. Check d=1 matched_hi & matched_lo dependence on match_byte (at pos - rep0)! ===")
    # Make RAW512[-32] = 0x55 (for d=0), RAW512[-31] = 0x55 vs 0xa3 (for d=1)!
    for label, b_d1 in [("match_d1=0x55 (same)", 0x55), ("match_d1=0x53 (diff m_lo)", 0x53), ("match_d1=0xa5 (diff m_hi)", 0xa5)]:
        raw_mod = bytearray(RAW512)
        # Match 1 copies 4 bytes at -32..-29 (all 0x55).
        # Then d=0 is at pos=4 -> match_byte = raw_mod[-28] = 0x55!
        # Then d=1 is at pos=5 -> match_byte = raw_mod[-27] = b_d1!
        raw_mod[-28] = 0x55
        raw_mod[-27] = b_d1
        pref = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(raw_mod) << 12) | 1) + bytes(raw_mod)
        for which in ["hi", "lo"]:
            outs = []
            for tval in [0, 1]:
                enc = RansEncoder(b"\x00" * 32)
                encode_delta(enc, 64)
                enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2 * 1024, 1024)
                enc.add_sym(1 * 1024, 1024); enc.add_sym(15 * 1024, 1024)
                # d=0 writes 0x55 (h=5, l=5; match_byte=0x55)
                enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
                # d=1 PROBE (prev=0x55, match_byte=b_d1)
                enc.add_sym(8192, 8192)
                if which == "hi":
                    ps = enc.slot; enc.add_sym(100, 1); enc.add_sym(100, 900)
                else:
                    # Send hi == b_d1 >> 4 (so matched_lo is used!)
                    enc.add_sym((b_d1 >> 4) * 1024 + 100, 800)
                    ps = enc.slot; enc.add_sym(100, 1)
                enc.add_sym(0, 4000); enc.add_sym(15500, 100); enc.add_sym(8 * 1024 + 100, 800)  # rem=26 -> s1=8
                tail = bytearray(32); struct.pack_into("<I", tail, ps * 4, tval)
                enc.tail_words = struct.unpack("<8I", tail)
                pl = enc.finish()
                dec = oracle.decode(pref + struct.pack("<I", len(pl) << 12) + pl + TERM, 524288 + 128)
                if len(dec) != 524288 + 64: outs = None; break
                outs.append(struct.unpack_from("<I", dec, 524288 + 32 + ps * 4)[0])
            f = ((outs[1] - outs[0]) & 0xFFFFFFFF) if outs else None
            print(f"  {label:28s} d=1 {which}_nib[0]: freq={f}")


if __name__ == "__main__":
    test_hi_lo_between_depths()
