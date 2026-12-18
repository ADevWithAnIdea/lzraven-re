#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 2d: Extract exact lit_state_count, mat_state_count, binary & 16-ary CDF adaptation."""

import json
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


# Reusable 512 KiB raw block filled with unique position-dependent bytes
# Wait: make it fast by filling 512 KiB with (i % 251) or similar, and last 64 bytes unique!
RAW512 = bytes((i * 131 + (i >> 8) * 17) & 0xFF for i in range(524288))


def probe_binary_adaptation():
    """Probe exact binary is_match[state][posState] adaptation formula and bounds."""
    print("=== 1. Binary is_match adaptation ===")
    # In block 1 after RAW512 (pos = 524288, pos & 3 == 0, state = 0):
    # Wait: if we emit 4 literals (each advances pos by 1 -> pos%4 cycles 0,1,2,3,0),
    # then at pos = 524288 + 4, pos%4 == 0 AND state is STILL 0 (literal run)!
    # Let's check what p is at pos=524288+0, +4, +8, +12, +16... by reading out (cum, freq)
    # on a match at pos=524288 + 4*k!
    # Wait: after k literals (0..28), we do is_match=1, cmd=12 (rep0_long), len=(32 - 4*k)...
    # Even simpler: emit 4*k literals (bytes 0x00), then 1 match of length (32 - 4*k) with rep0!
    #Wait: for k=1..3 (4, 8, 12 literals), remaining len = 28, 24, 20 (>= 18 -> rep0_long works!).
    # Wait: if we emit a literal at pos=0 (state 0, posState 0), does state stay 0?
    # Let's test k=0, 1, 2, 3 (4*k literals) and measure the is_match=1 (cum, freq) at slot (2 + 12*k) % 8!
    # Wait: each literal takes 3 slots (is_match, hi_nib, lo_nib).
    # 4 literals take 12 slots! We just need to read out `st[probe_slot]` at the end —
    # make sure `probe_slot` is NOT used again after the probe!
    # After is_match=1 (slot S), cmd=12 (S+1), s1=10 (S+2), esc10 (S+3): ONLY 3 more slots used!
    # So slot S is NEVER reused! Its final tail_u32[S] gives exact (cum, freq)!!
    for k in range(4):
        n_lit = 4 * k
        rem = 32 - n_lit
        # To avoid renorm mismatch when a slot is reused, use freq=8192 for prefix is_match=0
        # and freq=1024 for prefix nibbles! Wait: if freq_enc != freq_true, st[s] drifts slightly,
        # so let's instead just check exact binary adaptation using a 1-hit test (k=1: emit 1 literal
        # at pos%4==0, then 3 literals at pos%4==1,2,3 -> NO slot needs exact match if we encode
        # with actual updated probs, OR use k=0..1 first!).
        # Actually, let's compute the exact binary prob iteratively as we measure it!
        break

    # Iterative exact measurement of binary is_match[0][0] when hit repeatedly by is_match=0!
    p_cur = [8192, 8192, 8192, 8192]  # posState 0,1,2,3
    # Literal nibbles (hi=0, lo=0) also adapt! Let's just use unique bytes so we don't hit same lit ctx,
    # OR better: measure 16-ary nibble update FIRST, or use 4-byte block with 1 lit at pos 0?
    # Wait: if we emit 1 match of length 4 (rep0_short), pos%4 stays 0!
    # For is_match=0: after 1 literal at pos=0 (posState=0), emit a rep0_short of length 3 (pos becomes 4, posState=0)!
    # Wait: that changes state! Instead, emit 4 literals with DIFFERENT nibbles:
    # Actually, let's just emit 4 literals (each uses 3 slots: 12 slots -> slots 2,3,4,5,6,7,0,1,2,3,4,5).
    # Wait: in a 64-byte block with tail=0, why did k=1 fail? Let's check with exact freq=8192 & 1024!
    for k in [0, 1]:
        n_lit = 4 * k
        rem = 32 - n_lit
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, 64)
            for li in range(n_lit):
                enc.add_sym(8192, 8192)  # is_match = 0 (approx real freq so no renorm mismatch!)
                enc.add_sym(0, 1024)     # hi nib = 0
                enc.add_sym(0, 1024)     # lo nib = 0
            probe_slot = enc.slot
            enc.add_sym(0, 1)            # is_match = 1 PROBE!
            enc.add_sym(15360, 256)      # cmd 12 rep0_long
            v_len = rem - 18
            if v_len <= 9:
                enc.add_sym(v_len * 1024, 1024)
            else:
                enc.add_sym(10 * 1024, 1024)
                enc.add_sym((v_len - 10) * 1024, 1024)
            tail = bytearray(32)
            struct.pack_into("<I", tail, probe_slot * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = oracle.decode(wrap_stream([(1, RAW512), (0, enc.finish())]), 524288 + 256)
            assert len(dec) == 524288 + 64, f"failed k={k} tval={tval} len={len(dec)}"
            out_w, = struct.unpack_from("<I", dec, 524288 + 32 + probe_slot * 4)
            outs.append(out_w)
        print(f"  after {n_lit:2d} literals ({k} hits of is_match=0 to [state=0][posState=0]): p = {outs[1] - outs[0]}")

    # Now probe repeated is_match=1 hits!
    # Wait: after a match, state changes from 0 to a match state! So to hit the SAME state+posState
    # repeatedly on is_match=1, emit a rep0_long of length 4 (or rep0_short of length 4, cmd=8, s=2)
    # repeatedly! After the first match, state enters a match state; after the 2nd, 3rd, 4th match
    # of length 4, pos%4 stays 0 and state stays in the match-after-rep state!
    print("  Repeated is_match=1 (rep0_short len=4, pos%4==0):")
    for k in range(6):
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, 64)
            for _ in range(k):
                enc.add_sym(0, 1)          # is_match = 1
                enc.add_sym(14000, 1)      # wait: we need cmd 8 (rep0_short)! Let's find cmd 8 cum first!
            # We'll test repeated is_match=1 right after we dump lit_state_count & mat_state_count!
            break


def dump_command_cdf(after_match: bool):
    """Extract all 16 entries of initial command CDF (state 0 if not after_match, match state if after_match)."""
    label = "mat_state_count (after match)" if after_match else "lit_state_count (initial state 0)"
    print(f"\n=== Extracting {label} ===")
    # To test EVERY v in [0, 16384), we want to know which command c is decoded at v AND its exact (cum, freq)!
    # Strategy: Make a block of length 64 (coded_end = 32) after RAW512.
    # If after_match: first emit a rep0_long of length 18 (cmd 12, s1=0) -> wait: that leaves 14 bytes!
    # Better: make block length 96 (coded_end = 64)!
    # If after_match: emit rep0_long of length 18 -> pos advances 18, remaining = 46 bytes!
    # Wait: at the probe point, remaining = R bytes (say R = 32 or R = 46).
    # We don't know WHICH command c is decoded at `v`, so we try our 4 continuation templates:
    #   Template A (cmd 12..15, rep_long, len=R): s1=10 (or 11), rung -> writes R bytes, DONE!
    #   Template B (cmd 8..11, rep_short, len=2): s=0 (writes 2 bytes), then is_match=1, cmd12, len=R-2!
    #   Template C (cmd 7, short_rep, len=1): writes 1 byte, then is_match=1, cmd12, len=R-1!
    #   Template D (cmd 0..6, fresh match, len=R): s1/esc for len=R (base 2!), then d1=0, d2=0, bypass(0..25 bits)!
    # WAIT A SECOND! Even simpler: for Template D, `len = 2 + v`, and for distance class c,
    # d1=0, d2=0 -> how many bypass bits? Let's try n_bypass = 0..24!
    # Let's scan v = 0, and whenever we find (cum, freq), JUMP straight to v = cum + freq!!
    # That finds ALL 16 entries in 16 steps!!
    entries = []
    v = 0
    while v < 16384:
        found = None
        # Try templates!
        # Wait: block size 96 -> coded_end = 64.
        # Prefix if after_match: cmd 12 (rep0_long) len=18 (s1=0) -> uses 18 bytes, rem = 46.
        # Wait: cmd 12 at prefix would ADAPT mat_state_count? No, prefix is in state 0 (adapts lit_state_count!),
        # leaving mat_state_count 100% UNTOUCHED!!
        rem = 46 if after_match else 32
        blk_len = 96 if after_match else 64

        def make_prefix(enc):
            encode_delta(enc, blk_len)
            if after_match:
                enc.add_sym(0, 8192)    # is_match = 1
                enc.add_sym(15360, 256) # cmd 12 (rep0_long)
                enc.add_sym(0, 1024)    # s1 = 0 -> len = 18

        def try_template(kind, extra_syms, bypass_bits=0):
            # Test with tail[probe_slot] = 0 and 1
            outs = []
            dec0 = None
            for tval in [0, 1]:
                enc = RansEncoder(b"\x00" * 32)
                make_prefix(enc)
                enc.add_sym(0, 8192)    # is_match = 1
                probe_slot = enc.slot
                enc.add_sym(v, 1)       # PROBE command!
                for sym_v, sym_f in extra_syms:
                    enc.add_sym(sym_v, sym_f)
                if bypass_bits > 0:
                    enc.add_bypass(0, bypass_bits)
                # Ensure probe_slot wasn't reused! (extra_syms + (1 if bypass_bits else 0) must be <= 7)
                if len(extra_syms) + (1 if bypass_bits else 0) >= 8:
                    return None
                tail = bytearray(32)
                struct.pack_into("<I", tail, probe_slot * 4, tval)
                enc.tail_words = struct.unpack("<8I", tail)
                dec = oracle.decode(wrap_stream([(1, RAW512), (0, enc.finish())]), 524288 + blk_len + 64)
                if len(dec) != 524288 + blk_len:
                    return None
                out_w, = struct.unpack_from("<I", dec, 524288 + blk_len - 32 + probe_slot * 4)
                outs.append(out_w)
                if tval == 0:
                    dec0 = dec
            freq = (outs[1] - outs[0]) & 0xFFFFFFFF
            cum = (v - outs[0]) & 0xFFFFFFFF
            if freq == 0 or freq > 16384 or cum > v or cum + freq <= v:
                return None
            # Check what bytes were written at probe pos!
            p0 = 524288 + (18 if after_match else 0)
            written = dec0[p0:p0 + rem]
            return (kind, cum, freq, written[:8])

        # Helper for rep_long length L (18..46)
        def rep_long_syms(L):
            vl = L - 18
            if vl <= 9:
                return [(vl * 1024 + 500, 500)]
            elif vl <= 25:
                return [(10 * 1024 + 500, 500), ((vl - 10) * 1024 + 500, 500)]
            else:
                return [(11 * 1024 + 500, 500), ((vl - 26) * 1024 + 500, 500)]

        # Helper for match length L (base 2 -> vl = L - 2: 30 or 44)
        def match_len_syms(L):
            vl = L - 2
            if vl <= 9:
                return [(vl * 1024 + 500, 500)]
            elif vl <= 25:
                return [(10 * 1024 + 500, 500), ((vl - 10) * 1024 + 500, 500)]
            elif vl <= 41:
                return [(11 * 1024 + 500, 500), ((vl - 26) * 1024 + 500, 500)]
            else:
                return [(12 * 1024 + 500, 500), ((vl - 42) * 1024 + 500, 500)]

        # Try Template A: rep_long (len = rem)
        found = try_template("rep_long", rep_long_syms(rem))
        # Try Template B: rep_short (len = 2, s=0) + is_match=1 + cmd12 + rep_long(rem-2)
        if not found:
            found = try_template("rep_short", [(500, 500), (0, 8192), (15500, 256)] + rep_long_syms(rem - 2))
        # Try Template C: short_rep (len = 1) + is_match=1 + cmd12 + rep_long(rem-1)
        if not found:
            found = try_template("short_rep", [(0, 8192), (15500, 256)] + rep_long_syms(rem - 1))
        # Try Template D: fresh match (len = rem) + d1=0 + d2=0 + bypass(0..24)
        if not found:
            ms = match_len_syms(rem)
            for nb in range(0, 22):
                found = try_template(f"fresh_b{nb}", ms + [(500, 500), (500, 500)], bypass_bits=nb)
                if found:
                    break
            if not found:
                for nb in range(0, 10):
                    found = try_template(f"fresh1d_b{nb}", ms + [(500, 500)], bypass_bits=nb)
                    if found:
                        break
        if not found:
            print(f"  FAILED at v={v}!")
            break
        kind, cum, freq, w8 = found
        # Find where w8 came from in RAW512 (distance back from p0)!
        p0 = 524288 + (18 if after_match else 0)
        # Check distance in RAW512 + prefix
        hist = RAW512 + (bytes([RAW512[-1]]) * 18 if after_match else b"")
        dist = None
        idx = hist.rfind(w8[:4])
        if idx != -1:
            dist = len(hist) - idx
        entries.append((len(entries), kind, cum, freq, freq // 256, dist))
        print(f"  sym {len(entries)-1:2d}: kind={kind:12s} cum={cum:5d} freq={freq:5d} (x256={freq/256:5.2f}) sample_dist={dist} w4={w8[:4].hex()}")
        v = cum + freq
    print(f"  Total symbols: {len(entries)}, sum_freq={v}")
    return entries


if __name__ == "__main__":
    probe_binary_adaptation()
    lit_entries = dump_command_cdf(after_match=False)
    mat_entries = dump_command_cdf(after_match=True)
