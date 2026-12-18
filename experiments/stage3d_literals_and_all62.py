#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3d: Completely identify the 512 literal CDFs and all 62 length/dist CDFs + rates."""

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


def probe_symbol(build_fn, blk_len, probe_v):
    outs = []
    dec0 = None
    for tval in [0, 1]:
        enc = RansEncoder(b"\x00" * 32)
        ps = build_fn(enc, probe_v)
        tail = bytearray(32)
        struct.pack_into("<I", tail, ps * 4, tval)
        enc.tail_words = struct.unpack("<8I", tail)
        dec = decode_after_raw(enc.finish(), blk_len)
        if not dec:
            return None
        out_w, = struct.unpack_from("<I", dec, blk_len - 32 + ps * 4)
        outs.append(out_w)
        if tval == 0:
            dec0 = dec
    freq = (outs[1] - outs[0]) & 0xFFFFFFFF
    cum = (probe_v - outs[0]) & 0xFFFFFFFF
    return cum, freq, dec0


def probe_literals():
    print("=== 1. Literal hi_nib & lo_nib context dependencies ===")
    # Emit k literals of 0x55 (same as RAW512[-1]=0x55) so prev_byte is ALWAYS 0x55!
    # Check at which k (1, 2, 3, 4) hi_nib[0] becomes != 1024!
    # Note: for k literals, remaining = 32 - (k+1) -> finish with rep0_long!
    for k in [1, 2, 3, 4]:
        rem = 32 - (k + 1)
        def build(enc, pv):
            encode_delta(enc, 64)
            for _ in range(k):
                enc.add_sym(8192, 8192)
                enc.add_sym(5 * 1024, 1024)
                enc.add_sym(5 * 1024, 1024)
            # Probe literal k+1 hi_nib[0]
            enc.add_sym(8192, 8192)
            ps = enc.slot
            enc.add_sym(pv, 1)
            enc.add_sym(0, 1024)
            # Finish
            enc.add_sym(0, 8192); enc.add_sym(15360, 256)
            vl = rem - 18
            if vl <= 9:
                enc.add_sym(vl * 1024, 1024)
            else:
                enc.add_sym(10 * 1024, 1024); enc.add_sym((vl - 10) * 1024, 1024)
            return ps
        res = probe_symbol(build, 64, 100)
        print(f"  after {k} literals of 0x55 (pos%4={k%4}), probe hi_nib[0]: {res[:2] if res else None}")

    # Wait! Why did k=1..4 all give something? Let's test if pos%4==0 OR prev_byte bits OR state changed!
    # Also test: what if we emit 4 literals with DIFFERENT prev_byte before the 5th literal (at pos%4==0)?
    # Specifically: lit0=0x55 (at pos 0, prev=0x55), lit1=0x00, lit2=0x00, lit3=b3 (at pos 3), probe lit4 (at pos 4, prev=b3)!
    # Notice lit0 (at pos 0, prev=0x55) wrote hi=5, lo=5!
    # Now at lit4 (at pos 4, pos%4==0, prev=b3): test b3 = 0x55 vs 0x55 ^ (1<<bit) for bit 0..7!
    print("\n  Testing prev_byte bits at pos%4==0 (lit0 at pos=0 had prev=0x55, wrote hi=5,lo=5):")
    for name, b3 in [("exact 0x55", 0x55)] + [(f"flip b{bit}", 0x55 ^ (1 << bit)) for bit in range(8)]:
        def build(enc, pv):
            encode_delta(enc, 64)
            # lit0 = 0x55 (prev = 0x55) -> hits hi_nib(prev=0x55) with sym=5!
            enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            # lit1 = 0x00, lit2 = 0x00
            for _ in range(2):
                enc.add_sym(8192, 8192); enc.add_sym(0, 1024); enc.add_sym(0, 1024)
            # lit3 = b3 (so prev_byte for lit4 is b3!)
            enc.add_sym(8192, 8192); enc.add_sym((b3 >> 4) * 1024, 1024); enc.add_sym((b3 & 15) * 1024, 1024)
            # Probe lit4 hi_nib[0]!
            enc.add_sym(8192, 8192)
            ps = enc.slot
            enc.add_sym(pv, 1)
            enc.add_sym(0, 1024)
            # Finish: rem = 32 - 5 = 27 -> s1 = 9
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(9 * 1024, 1024)
            return ps
        res = probe_symbol(build, 64, 100)
        print(f"    b3=0x{b3:02x} ({name:10s}) -> lit4 hi_nib[0]: {res[:2] if res else None}")

    # Test lo_nib dependencies at pos%4==0 (lit0 wrote hi=5, lo=5 with prev=0x55; now at lit4 with prev=b3 and hi=h4)!
    print("\n  Testing lo_nib dependencies at pos%4==0 (lit0 had prev=0x55, hi=5, lo=5):")
    for label, b3, h4 in [
        ("same prev=0x55, same hi=5", 0x55, 5),
        ("same prev=0x55, diff hi=4", 0x55, 4),
        ("same prev=0x55, diff hi=0", 0x55, 0),
        ("diff prev=0x00, same hi=5", 0x00, 5),
        ("flip prev b7=0xd5, hi=5",   0xd5, 5),
        ("flip prev b4=0x45, hi=5",   0x45, 5),
        ("flip prev b3=0x5d, hi=5",   0x5d, 5),
    ]:
        def build(enc, pv):
            encode_delta(enc, 64)
            enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            for _ in range(2):
                enc.add_sym(8192, 8192); enc.add_sym(0, 1024); enc.add_sym(0, 1024)
            enc.add_sym(8192, 8192); enc.add_sym((b3 >> 4) * 1024, 1024); enc.add_sym((b3 & 15) * 1024, 1024)
            enc.add_sym(8192, 8192)
            enc.add_sym(h4 * 1024, 1024)
            ps = enc.slot
            enc.add_sym(pv, 1)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(9 * 1024, 1024)
            return ps
        res = probe_symbol(build, 64, 100)
        print(f"    {label:28s} -> lit4 lo_nib[0]: {res[:2] if res else None}")


def probe_matched_literals():
    print("\n=== 2. Matched literal (lit_lam_ctx == 0, immediately after a match!) ===")
    # Emit 1 match (rep0_long len=20 -> now in match state! lit_lam_ctx = 0!).
    # Wait: after rep0_long len=20 (dist=1), match_byte = byte at rep0 (which equals prev_byte!).
    # Better: use fresh match c=0 dist=10 len=4 (pos advances 4 -> pos%4==0!), so rep0 = 10!
    # Now match_byte = output[pos - 10], while prev_byte = output[pos - 1]!
    # Let's check: emit match1 (fresh dist=10 len=4), then lit1 (matched literal! writes byte L1),
    # then match2 (fresh dist=D2 len=3 so total +8 -> pos%4==0, rep0=D2!), then PROBE lit2 (matched literal!)
    # We can choose D2 so match_byte of lit2 matches or differs from match_byte of lit1,
    # and prev_byte of lit2 matches or differs from prev_byte of lit1!
    # Even simpler: first check if lit1 (matched literal, right after match) uses a DIFFERENT CDF than state 0!
    # Hit lit0 at pos=0 (state 0, prev=0x55, wrote hi=5,lo=5), then match (rep0_short len=3 -> pos=4),
    # then probe lit1 (matched literal at pos=4, prev=0x55, match_byte=0x55)!
    def build_check_sep(enc, pv):
        encode_delta(enc, 64)
        # lit0 at pos=0 (prev=0x55, state=0 -> lit_lam_ctx=4): hi=5, lo=5
        enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
        # match: rep0_short (cmd 8, cum=10240 in lit_state) len=3 (s=1) -> copies 0x55 x3! pos=4, prev=0x55, match_byte=0x55!
        enc.add_sym(0, 8192); enc.add_sym(10240, 4352); enc.add_sym(1 * 1024, 1024)
        # lit1 at pos=4 (state=match -> lit_lam_ctx=0): PROBE hi_nib[0]!
        enc.add_sym(8192, 8192)
        ps = enc.slot
        enc.add_sym(pv, 1)
        enc.add_sym(0, 1024)
        # Finish: rem = 32 - 5 = 27 -> rep0_long s1=9
        enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(9 * 1024, 1024)
        return ps
    res = probe_symbol(build_check_sep, 64, 100)
    print(f"  matched literal hi_nib[0] after state-0 literal (same prev=0x55): {res[:2] if res else None} (1024=separate!)")


def probe_cmd_rate_and_ladder_subcontexts():
    print("\n=== 3. cmd_cdf rate, dist[c] rates, and length ladder esc10/rung2/esc14 contexts & rates ===")
    # A. cmd_cdf rate: hit 1 (state 0 -> M1), hit 2 (M1 -> M2), hit 3 (M2 -> M2, mutates cmd_cdf[M2]!), hit 4 (PROBE cmd_cdf[M2]!)
    def build_cmd4(enc, pv):
        blk_len = 32 + 20 * 4  # 112
        encode_delta(enc, blk_len)
        for _ in range(3):
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(2048, 1024)
        enc.add_sym(0, 8192)
        ps = enc.slot
        enc.add_sym(pv, 1)
        enc.add_sym(2048, 1024)
        return ps
    res = probe_symbol(build_cmd4, 112, 15500)
    if res:
        cum, freq, _ = res
        init_mat = [17, 17, 17] + [1]*13
        cdf = []; s = 0
        for x in init_mat: s += x*256; cdf.append(s)
        for r in [5, 6, 7]:
            c1 = update_cdf(cdf, 12, r)
            if (c1[11], c1[12] - c1[11]) == (cum, freq):
                print(f"  cmd_cdf[M2] after 1 hit of cmd=12: cum={cum} freq={freq} -> EXACT MATCH rate={r}!")
                break
        else:
            print(f"  cmd_cdf[M2] after 1 hit: cum={cum} freq={freq}")

    # B. dist[0][0] and dist[0][1] rate! (Why did stage3c not print dist? Because build_dist had 10 syms,
    #    wait: in stage3c, cmd=0 in Hit 1 (state 0 -> M) used cum=0,freq=4352, AND in Hit 2 (state M) cmd=0 is ALSO 0..4352!
    #    Why did build_dist return None? Let's check!)
    for which in ["d1", "d2"]:
        def build_d(enc, pv):
            # blk_len = 64 (coded_end = 32):
            # Hit 1: fresh c=0, len=4 (s1=2), d1=3, d2=5 (dist=54)
            # Hit 2: fresh c=0, len=28 (v=26 -> s1=11, rung2=0!), PROBE d1=0 or d2=0!
            encode_delta(enc, 64)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2048, 1024)
            enc.add_sym(3 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(11 * 1024, 1024); enc.add_sym(0, 1024)
            if which == "d1":
                ps = enc.slot; enc.add_sym(pv, 1); enc.add_sym(0, 1024)
            else:
                enc.add_sym(0, 1024); ps = enc.slot; enc.add_sym(pv, 1)
            return ps
        res = probe_symbol(build_d, 64, 100)
        if res:
            cum, freq, _ = res
            u = [1024*(j+1) for j in range(16)]
            # Note: Hit 1 hit sym=3 (for d1) or sym=5 (for d2), so j=0 < sym -> freq decreases!
            matched = [r for r in [5, 6, 7, 8] if update_cdf(u, 3 if which == "d1" else 5, r)[0] == freq]
            print(f"  dist[0][{which}] after 1 hit (sym={3 if which=='d1' else 5}): cum={cum} freq={freq} -> rate={matched}")
        else:
            print(f"  dist[0][{which}]: FAILED")

    # C. Does dist[0][0] or dist[0][1] depend on match length (e.g. len=2, 3, 4, 5+) like LZMA?!
    print("  Checking if dist[0][0] / dist[0][1] depends on match length (len=2, 3, 4, 5, 28):")
    for len1 in [2, 3, 4, 5, 6]:
        for which in ["d1", "d2"]:
            rem = 32 - len1  # 30, 29, 28, 27, 26 -> all s1=11, rung2 = rem - 28 (wait: 26..41 -> v = rem-2 = 24..28!)
            vl2 = rem - 2
            def build_dl(enc, pv):
                encode_delta(enc, 64)
                enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym((len1 - 2) * 1024, 1024)
                enc.add_sym(3 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
                enc.add_sym(0, 8192); enc.add_sym(0, 4352)
                if vl2 <= 25:
                    enc.add_sym(10 * 1024, 1024); enc.add_sym((vl2 - 10) * 1024, 1024)
                else:
                    enc.add_sym(11 * 1024, 1024); enc.add_sym((vl2 - 26) * 1024, 1024)
                if which == "d1":
                    ps = enc.slot; enc.add_sym(pv, 1); enc.add_sym(0, 1024)
                else:
                    enc.add_sym(0, 1024); ps = enc.slot; enc.add_sym(pv, 1)
                return ps
            res = probe_symbol(build_dl, 64, 100)
            print(f"    len1={len1} -> len2={rem} dist[0][{which}] freq={res[1] if res else None}")


if __name__ == "__main__":
    probe_literals()
    probe_matched_literals()
    probe_cmd_rate_and_ladder_subcontexts()
