#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 2e: Extract ALL 16 entries of lit_state_count and mat_state_count, plus exact 16-ary & binary adaptation."""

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


RAW512 = bytes((i * 131 + (i >> 8) * 17) & 0xFF for i in range(524288))


def probe_all_cmds(after_match: bool):
    # Pre-build raw prefixes for 1, 3, 33 blocks (512K, 1.5M, 16.5M)
    # Wait: for cmd 6 we need 256.5 MiB! Let's test cmd 0..5 and 7..15 first with <= 16.5M,
    # then verify cmd 6 with a 257 MiB stream!
    rem = 46 if after_match else 32
    blk_len = 96 if after_match else 64

    def rep_long_syms(L):
        vl = L - 18
        if vl <= 9:
            return [(vl * 1024 + 500, 500)]
        elif vl <= 25:
            return [(10 * 1024 + 500, 500), ((vl - 10) * 1024 + 500, 500)]
        else:
            return [(11 * 1024 + 500, 500), ((vl - 26) * 1024 + 500, 500)]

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

    # Build reusable raw prefix bytes for n_raw raw blocks
    raw_hdr_blk = struct.pack("<I", (len(RAW512) << 12) | 1) + RAW512
    stream_hdr = struct.pack("<II", 0xECCA002B, 0)
    term = struct.pack("<I", 0)

    def try_at(v, n_raw, kind, extra_syms, bypass_bits=0):
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, blk_len)
            if after_match:
                enc.add_sym(0, 8192)
                enc.add_sym(15360, 256)
                enc.add_sym(0, 1024)
            enc.add_sym(0, 8192)
            probe_slot = enc.slot
            enc.add_sym(v, 1)
            for sv, sf in extra_syms:
                enc.add_sym(sv, sf)
            if bypass_bits > 0:
                enc.add_bypass(0, bypass_bits)
            if len(extra_syms) + (1 if bypass_bits else 0) >= 8:
                return None
            tail = bytearray(32)
            struct.pack_into("<I", tail, probe_slot * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            pl = enc.finish()
            # Build stream efficiently
            buf = stream_hdr + raw_hdr_blk * n_raw + struct.pack("<I", len(pl) << 12) + pl + term
            tot = n_raw * 524288 + blk_len
            dec = oracle.decode(buf, tot + 64)
            if len(dec) != tot:
                return None
            out_w, = struct.unpack_from("<I", dec, tot - 32 + probe_slot * 4)
            outs.append(out_w)
        freq = (outs[1] - outs[0]) & 0xFFFFFFFF
        cum = (v - outs[0]) & 0xFFFFFFFF
        if freq == 0 or freq > 16384 or cum > v or cum + freq <= v:
            return None
        return (kind, cum, freq)

    results = []
    v = 0
    while v < 16384:
        res = None
        # Try fast n_raw=1 templates first: rep_long, rep_short, short_rep, fresh(0..3)
        res = try_at(v, 1, "rep_long", rep_long_syms(rem))
        if not res:
            res = try_at(v, 1, "rep_short", [(500, 500), (0, 8192), (15500, 256)] + rep_long_syms(rem - 2))
        if not res:
            res = try_at(v, 1, "short_rep", [(0, 8192), (15500, 256)] + rep_long_syms(rem - 1))
        if not res:
            ms = match_len_syms(rem)
            for nb in [0, 4, 8, 12, 16]:
                res = try_at(v, 1, f"fresh_b{nb}", ms + [(500, 500), (500, 500)], bypass_bits=nb)
                if res:
                    break
        if not res:
            # Try n_raw=3 (1.5 MiB) for cmd 4
            ms = match_len_syms(rem)
            for nb in [14, 15, 16, 17, 18]:
                res = try_at(v, 3, f"fresh4_b{nb}", ms + [(500, 500), (500, 500)], bypass_bits=nb)
                if res:
                    break
        if not res:
            # Try n_raw=33 (16.5 MiB) for cmd 5
            ms = match_len_syms(rem)
            for nb in [18, 19, 20, 21, 22]:
                res = try_at(v, 33, f"fresh5_b{nb}", ms + [(500, 500), (500, 500)], bypass_bits=nb)
                if res:
                    break
        if not res:
            # Skip by 256 to find cmd 7 (gap is cmd 6!)
            results.append(("GAP_CMD6?", v, 256))
            print(f"  v={v:5d}: GAP (likely cmd 6, min_dist > 256 MiB)")
            v += 256
            continue
        kind, cum, freq = res
        results.append((kind, cum, freq))
        print(f"  sym {len(results)-1:2d}: kind={kind:12s} cum={cum:5d} freq={freq:5d} (count={freq//256})")
        v = cum + freq
    return results


def probe_16ary_adaptation():
    """Measure exact 16-ary CDF adaptation formula, target, rounding, and rate!"""
    print("\n=== Measuring exact 16-ary CDF adaptation (rep_long s1 context, initially uniform 1024*(j+1)) ===")
    # Block 1 after RAW512:
    # Step 1: emit rep0_long with s1 = sym_hit (say sym_hit = 3 -> len = 18+3 = 21).
    #   This updates rep_long s1 CDF once!
    # Step 2: emit rep0_long again, and PROBE all 16 entries (or entries j=0..15) of rep_long s1 CDF!
    # Wait: make block length = 96 (coded_end = 64).
    # First rep0_long: len = 18 + 3 = 21 bytes (uses is_match=1, cmd=12, s1=3 -> 3 slots!).
    # Remaining bytes = 43.
    # Second rep0_long: we want to probe s1 = j!
    #   If j in 0..9: writes 18+j bytes (<= 27), then need a 3rd match to finish 43 - (18+j) bytes!
    #   Even simpler: choose block length = 32 + 21 + (18 + j) = 71 + j for j=0..9!
    #   Then the SECOND rep0_long lands EXACTLY on coded_end, NO 3rd match needed, and probe_slot is NEVER reused!!
    #   For j = 10..13: s1=j needs 1 extra rung2 sym (say rung2=0 -> len = 18 + 16*j - 150) -> choose blk_len = 32 + 21 + len!
    #   For j = 14: s1=14 needs esc14=0, rung2=0 -> len = 18 + 16*14 - 150 = 92 -> choose blk_len = 32 + 21 + 92!
    #   For j = 15: s1=15 -> len = 18 + 330 = 348 -> choose blk_len = 32 + 21 + 348!
    # THAT PROBES ALL 16 ENTRIES OF THE ADAPTED CDF TO EXACT 1-UNIT PRECISION!!
    for sym_hit in [0, 3, 15]:
        print(f"\n  After 1 hit of s1={sym_hit} on uniform CDF:")
        # Compute prefix length for sym_hit
        if sym_hit <= 9:
            hit_syms = [(sym_hit * 1024, 1024)]
            hit_len = 18 + sym_hit
        else:
            hit_syms = [(15 * 1024, 1024)]
            hit_len = 18 + 330

        cdfs = []
        v = 0
        for j in range(16):
            if j <= 9:
                extra = []
                l2 = 18 + j
            elif j == 10:
                extra = [(500, 500)]
                l2 = 18 + 10
            elif j <= 13:
                extra = [(500, 500)]
                l2 = 18 + 16 * j - 150
            elif j == 14:
                extra = [(500, 500), (500, 500)]
                l2 = 18 + 16 * 14 - 150
            else:
                extra = []
                l2 = 18 + 330
            blk_len = 32 + hit_len + l2
            # Probe at v (which should be inside symbol j's interval!)
            probe_v = v + 10  # slightly past previous boundary
            outs = []
            for tval in [0, 1]:
                enc = RansEncoder(b"\x00" * 32)
                encode_delta(enc, blk_len)
                # Hit 1 (in state 0 -> transitions to match state)
                enc.add_sym(0, 8192)
                enc.add_sym(15360, 256)
                for sv, sf in hit_syms:
                    enc.add_sym(sv, sf)
                # Hit 2 (probe!)
                enc.add_sym(0, 8192)
                enc.add_sym(15360, 256)
                probe_slot = enc.slot
                enc.add_sym(probe_v, 1)
                for sv, sf in extra:
                    enc.add_sym(sv, sf)
                tail = bytearray(32)
                struct.pack_into("<I", tail, probe_slot * 4, tval)
                enc.tail_words = struct.unpack("<8I", tail)
                pl = enc.finish()
                buf = wrap_stream([(1, RAW512), (0, pl)])
                dec = oracle.decode(buf, 524288 + blk_len + 64)
                assert len(dec) == 524288 + blk_len, f"failed hit={sym_hit} j={j} probe_v={probe_v}"
                out_w, = struct.unpack_from("<I", dec, 524288 + blk_len - 32 + probe_slot * 4)
                outs.append(out_w)
            freq = (outs[1] - outs[0]) & 0xFFFFFFFF
            cum = (probe_v - outs[0]) & 0xFFFFFFFF
            cdfs.append((j, cum, cum + freq, freq))
            v = cum + freq
        print("   j | old_cdf | new_cdf |  delta | freq")
        for j, cum, cdf_j, freq in cdfs:
            old = 1024 * (j + 1)
            print(f"  {j:2d} |  {old:5d}  |  {cdf_j:5d}  | {cdf_j - old:+6d} | {freq:5d}")


if __name__ == "__main__":
    print("=== lit_state_count ===")
    lit = probe_all_cmds(False)
    print("\n=== mat_state_count ===")
    mat = probe_all_cmds(True)
    probe_16ary_adaptation()
