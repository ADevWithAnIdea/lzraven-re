#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3c: Probe rep rotation, binary is_match=1 adaptation, length/dist/cmd/literal context indexing & rates."""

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


def probe_symbol_cdf(build_fn, blk_len, probe_v):
    """Run build_fn(enc, probe_v) with tail[probe_slot]=0 and 1, returning (cum, freq, dec0)."""
    outs = []
    dec0 = None
    for tval in [0, 1]:
        enc = RansEncoder(b"\x00" * 32)
        probe_slot = build_fn(enc, probe_v)
        tail = bytearray(32)
        struct.pack_into("<I", tail, probe_slot * 4, tval)
        enc.tail_words = struct.unpack("<8I", tail)
        dec = decode_after_raw(enc.finish(), blk_len)
        if not dec:
            return None
        out_w, = struct.unpack_from("<I", dec, blk_len - 32 + probe_slot * 4)
        outs.append(out_w)
        if tval == 0:
            dec0 = dec
    freq = (outs[1] - outs[0]) & 0xFFFFFFFF
    cum = (probe_v - outs[0]) & 0xFFFFFFFF
    return cum, freq, dec0


def probe_binary_match_adapt():
    print("=== 1. Binary is_match=1 adaptation (hit match state twice at pos%4==0) ===")
    # Hit 1 (state 0 -> match state M1): rep0_long len=20 (20%4==0)
    # Hit 2 (state M1 -> match state M2): rep0_long len=20 (20%4==0)
    # Hit 3 (probe is_match in M2 at pos%4==0!): rep0_long len=20 -> blk_len = 32 + 60 = 92
    # Wait: if M1 == M2 (both after rep0_long!), Hit 3 reads adapted is_match[M1][0]!
    # Let's check Hit 2 (fresh M1) and Hit 3 (after 1 hit of is_match=1 to M1) and Hit 4 (after 2 hits)!
    for n_hits in [1, 2, 3, 4]:
        blk_len = 32 + 20 * n_hits
        def build(enc, pv):
            encode_delta(enc, blk_len)
            for i in range(n_hits):
                if i == n_hits - 1:
                    ps = enc.slot
                    enc.add_sym(pv, 1)
                else:
                    enc.add_sym(0, 8192)
                enc.add_sym(15360, 256)
                enc.add_sym(2048, 1024)
            return ps
        # Note: if n_hits >= 3, slots wrap around, so use exactish freqs? Wait: 3*3 = 9 syms -> slot 2 wraps!
        # Let's check n_hits=1, 2, 3! For n_hits=3, slot 2 has only 2 syms (8192 + 1024 -> 5 bits -> no renorm!)
        # Wait: if slot 2 has freq_enc != freq_true on hit 1, it doesn't affect slot (2+3*(n-1))%8!
        res = probe_symbol_cdf(build, blk_len, 0)
        print(f"  hit #{n_hits} (pos%4==0): res={res[:2] if res else None}")


def probe_context_rates():
    print("\n=== 2. Adaptation rates for cmd, rep_short, match_len, rep_long, dist[c][0..1], literals ===")
    # A. Command CDF rate (hit cmd=12 twice in match state -> check freq of cmd=12 on 3rd match!)
    # Hit 1 (state 0 -> M): cmd=12, len=20
    # Hit 2 (state M -> M): cmd=12, len=20 (mutates cmd_cdf[M] once!)
    # Hit 3 (state M, PROBE cmd=12!): len=20 -> blk_len=92
    def build_cmd(enc, pv):
        encode_delta(enc, 92)
        enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(2048, 1024)
        enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(2048, 1024)
        enc.add_sym(0, 8192)
        ps = enc.slot
        enc.add_sym(pv, 1)
        enc.add_sym(2048, 1024)
        return ps
    res = probe_symbol_cdf(build_cmd, 92, 15500)
    if res:
        cum, freq, _ = res
        # Initial cmd=12 in mat_state_count is [15360, 15616), freq=256!
        # After 1 hit of sym=12:
        for r in [5, 6, 7]:
            init_mat = [17, 17, 17] + [1]*13
            cdf = []
            s = 0
            for x in init_mat:
                s += x * 256
                cdf.append(s)
            c1 = update_cdf(cdf, 12, r)
            if (c1[11], c1[12] - c1[11]) == (cum, freq):
                print(f"  cmd_cdf[M] after 1 hit of cmd=12: cum={cum} freq={freq} -> EXACT MATCH rate={r}!")
                break
        else:
            print(f"  cmd_cdf[M] after 1 hit of cmd=12: cum={cum} freq={freq} (no match in 5..7)")

    # B. dist[0][0] and dist[0][1] rates (SPEC says rate 7!)
    # Hit 1: fresh c=0, len=4 (s1=2), d1=0, d2=0 (dist=1)
    # Hit 2: fresh c=0, len=28 (s1=11, rung2=0 -> 2+26=28), PROBE d1=0 or d2=0!
    for which in ["d1", "d2"]:
        def build_dist(enc, pv):
            encode_delta(enc, 64)
            # Hit 1: len=4, d1=0, d2=0
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2048, 1024)
            enc.add_sym(0, 1024); enc.add_sym(0, 1024)
            # Hit 2: len=28 (s1=11, rung2=0), d1, d2
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(11*1024, 1024); enc.add_sym(0, 1024)
            if which == "d1":
                ps = enc.slot
                enc.add_sym(pv, 1)
                enc.add_sym(0, 1024)
            else:
                enc.add_sym(0, 1024)
                ps = enc.slot
                enc.add_sym(pv, 1)
            return ps
        res = probe_symbol_cdf(build_dist, 64, 100)
        if res:
            cum, freq, _ = res
            u = [1024*(j+1) for j in range(16)]
            matched = [r for r in [5, 6, 7, 8] if update_cdf(u, 0, r)[0] == freq]
            print(f"  dist[0][{which}] after 1 hit of 0: cum={cum} freq={freq} -> rate={matched}")

    # C. rep_short length CDF (cmd 8 = rep0_short, len = 2+s) rate & posState indexing!
    for len1 in [2, 4]:  # len1=2 -> pos%4 changes 0->2; len1=4 -> pos%4 stays 0->0!
        s1 = len1 - 2
        blk_len = 32 + len1 + 2 + 28  # wait: keep it 2 syms: rep0_short(len1) + rep0_short(len=2, PROBE) + rep0_long(len=30-len1)!
        rem = 32 - len1 - 2
        def build_rs(enc, pv):
            encode_delta(enc, 64)
            # Hit 1: cmd=8 (rep0_short, cum=10240 in lit_state), s = s1
            enc.add_sym(0, 8192); enc.add_sym(10240, 4352); enc.add_sym(s1 * 1024, 1024)
            # Hit 2: cmd=8 (in mat_state, cum=14336, freq=256), PROBE s=0!
            enc.add_sym(0, 8192); enc.add_sym(14336, 256)
            ps = enc.slot
            enc.add_sym(pv, 1)
            # Finish: cmd=12 (rep0_long), len=rem (28 or 26 -> s1=10, esc10=rem-28? Wait: rem=28->s1=10,esc10=0; rem=26->s1=8!)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256)
            vl = rem - 18
            if vl <= 9:
                enc.add_sym(vl * 1024, 1024)
            else:
                enc.add_sym(10 * 1024, 1024); enc.add_sym((vl - 10) * 1024, 1024)
            return ps
        res = probe_symbol_cdf(build_rs, 64, 100)
        if res:
            cum, freq, _ = res
            u = [1024*(j+1) for j in range(16)]
            matched = [r for r in [5, 6, 7] if update_cdf(u, s1, r)[0] == freq]
            print(f"  rep_short after len1={len1} (pos%4={len1%4}): s=0 freq={freq} (1024=unchanged, matched rate={matched})")

    # D. match length ladder s1, esc10, rung2, esc14: check posState indexing & rate!
    for len1 in [2, 4]:  # fresh match c=0, len1=2 (pos%4=2) vs len1=4 (pos%4=0)
        s1 = len1 - 2
        def build_ml(enc, pv):
            encode_delta(enc, 64)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(s1 * 1024, 1024)
            enc.add_sym(0, 1024); enc.add_sym(0, 1024)
            # Hit 2: fresh match c=0, PROBE s1=0 (len=2)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352)
            ps = enc.slot
            enc.add_sym(pv, 1)
            enc.add_sym(0, 1024); enc.add_sym(0, 1024)
            # Finish with rep0_long len = 32 - len1 - 2
            rem = 32 - len1 - 2
            enc.add_sym(0, 8192); enc.add_sym(15360, 256)
            vl = rem - 18
            if vl <= 9:
                enc.add_sym(vl * 1024, 1024)
            else:
                enc.add_sym(10 * 1024, 1024); enc.add_sym((vl - 10) * 1024, 1024)
            return ps
        # Note: >8 symbols after ps? Count: d1, d2, is_m, cmd, s1, (esc10) = 5 or 6 < 8! Safe!
        res = probe_symbol_cdf(build_ml, 64, 100)
        if res:
            cum, freq, _ = res
            u = [1024*(j+1) for j in range(16)]
            matched = [r for r in [5, 6, 7] if update_cdf(u, s1, r)[0] == freq]
            print(f"  match_len s1 after len1={len1} (pos%4={len1%4}): s=0 freq={freq} (matched rate={matched})")


def probe_literal_model():
    print("\n=== 3. Probing literal model (512 CDFs: hi_nib, lo_nib, prev_byte, lit_lam_ctx, matched literal!) ===")
    # Remember: in state 0 (lit_lam_ctx = 4, per SPEC.md §5.1 [4,3,3,2,1,2,1,2,1,0,0,0,0,0]),
    # after RAW512, what is the last byte of RAW512?
    last_b = RAW512[-1]
    print(f"  RAW512[-1] = 0x{last_b:02x} (hi={last_b>>4}, lo={last_b&15})")
    # Emit literal 1 = byte b1, then literal 2 = byte b2, then PROBE literal 3 (hi_nib and lo_nib)!
    # Wait: even simpler! Emit literal 1 = b1, then PROBE literal 2 hi_nib!
    # If literal 1 was at pos=524288 (prev_byte = RAW512[-1]) and literal 2 is at pos=524289 (prev_byte = b1):
    # - Test b1 = RAW512[-1] (same prev_byte!) vs b1 = RAW512[-1] ^ 0x01, ^0x08, ^0x10, ^0x20, ^0x40, ^0x80!
    #   Whichever bits of prev_byte select the hi_nib context will make literal 2 see the ADAPTED CDF
    #   when those bits match, and UNIFORM (1024) when they differ!!
    # Wait: what about posState? Emit 4 literals vs 1 literal to check if posState affects literals!
    # First test: emit 1 literal = b1 (at pos=0, prev=last_b), then PROBE literal 2 hi_nib=0 (at pos=1, prev=b1)!
    # Wait: if posState affects hi_nib, then pos=0 vs pos=1 will NEVER share context. Let's check BOTH!
    for name, b1 in [
        ("same_byte", last_b),
        ("flip_b0", last_b ^ 0x01),
        ("flip_b3", last_b ^ 0x08),
        ("flip_b4", last_b ^ 0x10),
        ("flip_b5", last_b ^ 0x20),
        ("flip_b6", last_b ^ 0x40),
        ("flip_b7", last_b ^ 0x80),
    ]:
        # Make block len = 64: lit 1 (b1), lit 2 (probe hi=0, lo=0), rep0_long len=30 (s1=10, esc10=2)
        def build(enc, pv):
            encode_delta(enc, 64)
            # Lit 1 = b1
            enc.add_sym(8192, 8192)
            enc.add_sym((b1 >> 4) * 1024, 1024)
            enc.add_sym((b1 & 15) * 1024, 1024)
            # Lit 2 = probe hi_nib = 0!
            enc.add_sym(8192, 8192)
            ps = enc.slot
            enc.add_sym(pv, 1)
            enc.add_sym(0, 1024)  # lo=0
            # Finish: rep0_long len=30
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(10*1024, 1024); enc.add_sym(2*1024, 1024)
            return ps
        res = probe_symbol_cdf(build, 64, 100)
        if res:
            cum, freq, _ = res
            print(f"  lit1=0x{b1:02x} ({name:10s}) -> lit2 hi_nib[0] freq={freq} (1024=different ctx!)")

    # Also test lo_nib! Does lo_nib depend on hi_nib of the CURRENT byte, prev_byte, etc.?
    print("  Testing lo_nib context sharing (lit1 = last_b, lit2 has hi=h2, probe lo_nib[0]):")
    for h2 in [last_b >> 4, (last_b >> 4) ^ 1, (last_b >> 4) ^ 8]:
        def build_lo(enc, pv):
            encode_delta(enc, 64)
            enc.add_sym(8192, 8192)
            enc.add_sym((last_b >> 4) * 1024, 1024)
            enc.add_sym((last_b & 15) * 1024, 1024)
            enc.add_sym(8192, 8192)
            enc.add_sym(h2 * 1024 + 50, 900)
            ps = enc.slot
            enc.add_sym(pv, 1)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(10*1024, 1024); enc.add_sym(2*1024, 1024)
            return ps
        res = probe_symbol_cdf(build_lo, 64, 100)
        if res:
            cum, freq, _ = res
            print(f"    lit1=0x{last_b:02x}, lit2 hi={h2:x} -> lit2 lo_nib[0] freq={freq}")


if __name__ == "__main__":
    probe_binary_match_adapt()
    probe_context_rates()
    probe_literal_model()
