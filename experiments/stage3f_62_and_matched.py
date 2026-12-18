#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3f: Nail down exact 62 length/dist CDFs and exact 512 literal CDFs."""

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


def decode_with_prefix(prefix: bytes, pl: bytes, blk_len: int) -> bytes:
    buf = prefix + struct.pack("<I", len(pl) << 12) + pl + TERM
    dec = oracle.decode(buf, 524288 + blk_len + 64)
    return dec[524288:] if len(dec) == 524288 + blk_len else b""


def probe_sym(prefix, build_fn, blk_len, probe_v):
    outs = []
    dec0 = None
    for tval in [0, 1]:
        enc = RansEncoder(b"\x00" * 32)
        ps = build_fn(enc, probe_v)
        tail = bytearray(32)
        struct.pack_into("<I", tail, ps * 4, tval)
        enc.tail_words = struct.unpack("<8I", tail)
        dec = decode_with_prefix(prefix, enc.finish(), blk_len)
        if not dec:
            return None
        out_w, = struct.unpack_from("<I", dec, blk_len - 32 + ps * 4)
        outs.append(out_w)
        if tval == 0:
            dec0 = dec
    freq = (outs[1] - outs[0]) & 0xFFFFFFFF
    cum = (probe_v - outs[0]) & 0xFFFFFFFF
    return cum, freq, dec0


def probe_62_cdfs():
    print("=== 1. Dissecting the 62 non-literal/non-cmd CDFs ===")

    # A. rep_short: does cmd=8 (rep0_short) share CDF with cmd=9 (rep1_short) at same pos%4==0?
    # Hit 1: cmd=8 (rep0_short, cum=10240 in lit state), s=2 (len=4 -> pos%4==0!)
    # Hit 2: cmd=9 (rep1_short, cum=14592 in mat state), PROBE s=0 (len=2)!
    # Finish: cmd=12 (rep0_long), len=26 (s1=8) -> blk_len=64
    def build_rs_rep(enc, pv):
        encode_delta(enc, 64)
        enc.add_sym(0, 8192); enc.add_sym(10240, 4352); enc.add_sym(2 * 1024, 1024)
        enc.add_sym(0, 8192); enc.add_sym(14592, 256)
        ps = enc.slot; enc.add_sym(pv, 1)
        enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(8 * 1024, 1024)
        return ps
    r = probe_sym(RAW1_PREFIX, build_rs_rep, 64, 100)
    print(f"  rep_short cmd8 -> cmd9 (same pos%4=0): freq={r[1] if r else None} (1008=SHARED, 1024=PER-REP)")

    # B. rep_long s1: does cmd=12 (rep0_long) share s1 CDF with cmd=13 (rep1_long) at same pos%4==0?
    def build_rl_rep(enc, pv):
        blk = 32 + 20 + 18  # 70
        encode_delta(enc, blk)
        enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(2 * 1024, 1024)
        enc.add_sym(0, 8192); enc.add_sym(15616, 256)
        ps = enc.slot; enc.add_sym(pv, 1)
        return ps
    r = probe_sym(RAW1_PREFIX, build_rl_rep, 70, 100)
    print(f"  rep_long s1 cmd12 -> cmd13 (same pos%4=0): freq={r[1] if r else None} (1008=SHARED, 1024=PER-REP)")

    # C. match_len s1: does cmd=0 (class 0) share s1 CDF with cmd=1 (class 1) at same pos%4==0?
    def build_ml_cls(enc, pv):
        blk = 32 + 4 + 28  # 64; Hit 1: cmd=0 len=4 (s1=2), Hit 2: cmd=1 len=2 (s1=0), Finish: rep0_long len=26 (s1=8)
        encode_delta(enc, blk)
        enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2 * 1024, 1024)
        enc.add_sym(0, 1024); enc.add_sym(0, 1024)
        enc.add_sym(0, 8192); enc.add_sym(4352, 4352)  # cmd=1 in mat state is [4352, 8704)!
        ps = enc.slot; enc.add_sym(pv, 1)
        enc.add_sym(0, 1024); enc.add_sym(0, 1024); enc.add_bypass(0, 2)  # c=1 d1=0 -> nb=2!
        enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(8 * 1024, 1024)
        return ps
    # Wait: count symbols after ps: d1, d2, bypass, is_m, cmd, s1 = 6 < 8! Safe!
    r = probe_sym(RAW1_PREFIX, build_ml_cls, 64, 100)
    print(f"  match_len s1 cmd0 -> cmd1 (same pos%4=0): freq={r[1] if r else None} (1008=SHARED, 1024=PER-CLASS)")

    # D. match_len esc10, rung2, esc14: check pos%4 dependence & rate!
    for l1 in [14, 16]:  # v = 12 (s1=10, esc10=2, pos%4=2) vs v = 14 (s1=10, esc10=4, pos%4=0)
        def build_me10(enc, pv):
            blk = 32 + l1 + 12  # Hit 2: v=10 (s1=10, esc10=0) -> len=12
            encode_delta(enc, blk)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(10 * 1024, 1024); enc.add_sym((l1 - 12) * 1024, 1024)
            enc.add_sym(0, 1024); enc.add_sym(0, 1024)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(10 * 1024 + 50, 900)
            ps = enc.slot; enc.add_sym(pv, 1)
            enc.add_sym(0, 1024); enc.add_sym(0, 1024)
            return ps
        r = probe_sym(RAW1_PREFIX, build_me10, 32 + l1 + 12, 100)
        print(f"  match_len esc10 after l1={l1} (pos%4={l1%4}): freq={r[1] if r else None}")

    for l1 in [30, 32]:  # s1=11, rung2=2 (len=30, pos%4=2) vs rung2=4 (len=32, pos%4=0)
        def build_mr2(enc, pv):
            blk = 32 + l1 + 28  # Hit 2: s1=11, rung2=0 -> len=28
            encode_delta(enc, blk)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(11 * 1024, 1024); enc.add_sym((l1 - 28) * 1024, 1024)
            enc.add_sym(0, 1024); enc.add_sym(0, 1024)
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(11 * 1024 + 50, 900)
            ps = enc.slot; enc.add_sym(pv, 1)
            enc.add_sym(0, 1024); enc.add_sym(0, 1024)
            return ps
        r = probe_sym(RAW1_PREFIX, build_mr2, 32 + l1 + 28, 100)
        print(f"  match_len rung2 after l1={l1} (pos%4={l1%4}): freq={r[1] if r else None}")

    # E. Check if dist[c][1] (d2, the low 4 bits) is indexed by c, or by d1, or by pos%4, or SHARED across c!
    # Hit 1: cmd=0 (c=0), len=4, d1=3, d2=5
    # Hit 2: cmd=1 (c=1), len=28 (s1=11, rung2=0), d1=0, PROBE d2=0, bypass(0, 2)!
    def build_d2_cross_c(enc, pv):
        blk = 64
        encode_delta(enc, blk)
        enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2 * 1024, 1024)
        enc.add_sym(3 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
        enc.add_sym(0, 8192); enc.add_sym(4352, 4352); enc.add_sym(11 * 1024, 1024); enc.add_sym(0, 1024)
        enc.add_sym(0, 1024)  # d1=0
        ps = enc.slot; enc.add_sym(pv, 1)  # PROBE d2=0!
        enc.add_bypass(0, 2)  # nb=2 for c=1 d1=0
        return ps
    r = probe_sym(RAW1_PREFIX, build_d2_cross_c, 64, 100)
    print(f"  dist d2 cmd0 -> cmd1: freq={r[1] if r else None} (1016=SHARED across c, 1024=PER-CLASS)")

    # Check if dist[0][1] (d2) depends on d1 (d1=3 vs d1=4)!
    def build_d2_by_d1(enc, pv):
        blk = 64
        encode_delta(enc, blk)
        enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2 * 1024, 1024)
        enc.add_sym(3 * 1024, 1024); enc.add_sym(5 * 1024, 1024)  # d1=3, d2=5
        enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(11 * 1024, 1024); enc.add_sym(0, 1024)
        enc.add_sym(4 * 1024, 1024)  # d1=4 (DIFFERENT from 3!)
        ps = enc.slot; enc.add_sym(pv, 1)  # PROBE d2=0!
        return ps
    r = probe_sym(RAW1_PREFIX, build_d2_by_d1, 64, 100)
    print(f"  dist[0] d2 with d1=3 -> d1=4: freq={r[1] if r else None} (1016=INDEP of d1, 1024=DEPENDS on d1)")

    # Check if dist[0][0] (d1) depends on pos%4!
    def build_d1_pos(enc, pv):
        blk = 64
        encode_delta(enc, blk)
        enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(1 * 1024, 1024)  # len=3 -> pos%4=3
        enc.add_sym(3 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
        enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(11 * 1024, 1024); enc.add_sym(1 * 1024, 1024)  # len=29
        ps = enc.slot; enc.add_sym(pv, 1); enc.add_sym(0, 1024)
        return ps
    r = probe_sym(RAW1_PREFIX, build_d1_pos, 64, 100)
    print(f"  dist[0] d1 pos%4=0 -> pos%4=3: freq={r[1] if r else None} (1016=INDEP of pos%4, 1024=DEPENDS)")

    # Check if dist[0][0] (d1) depends on state (lit vs mat) or match_len (s1=0..2 vs s1>=3)!
    # Wait: earlier len1=2 -> len2=30 gave 1016, meaning len=2 and len=30 SHARE dist[0][0] AND lit state & mat state SHARE dist[0][0]!
    # What about rep_short cmd=8..11: check ALL 4 rep indices vs cmd=8!
    for c2 in [9, 10, 11]:
        def build_rsk(enc, pv):
            encode_delta(enc, 64)
            enc.add_sym(0, 8192); enc.add_sym(10240, 4352); enc.add_sym(2 * 1024, 1024)
            enc.add_sym(0, 8192); enc.add_sym(14336 + (c2 - 8) * 256, 256)
            ps = enc.slot; enc.add_sym(pv, 1)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(8 * 1024, 1024)
            return ps
        r = probe_sym(RAW1_PREFIX, build_rsk, 64, 100)
        print(f"  rep_short cmd8 -> cmd{c2}: freq={r[1] if r else None}")


def probe_matched_literal_clean():
    print("\n=== 2. Matched literal (depth=0) clean probe (exact minimal symbols!) ===")
    # Use custom RAW512 where we place pairs (pb, mb) at offsets near the end!
    custom = bytearray(RAW512)
    pairs = [
        ("base(p=55,m=a3)",      0x55, 0xa3),
        ("same(p=55,m=a3)",      0x55, 0xa3),
        ("diff_p_b5(p=75,m=a3)", 0x75, 0xa3),
        ("diff_p_b6(p=15,m=a3)", 0x15, 0xa3),
        ("diff_p_b7(p=d5,m=a3)", 0xd5, 0xa3),
        ("diff_m_b0(p=55,m=a2)", 0x55, 0xa2),
        ("diff_m_b3(p=55,m=ab)", 0x55, 0xab),
        ("diff_m_b4(p=55,m=b3)", 0x55, 0xb3),
        ("diff_m_b5(p=55,m=83)", 0x55, 0x83),
        ("diff_m_b6(p=55,m=e3)", 0x55, 0xe3),
        ("diff_m_b7(p=55,m=23)", 0x55, 0x23),
    ]
    offs = {}
    for idx, (name, pb, mb) in enumerate(pairs):
        p = 524288 - 240 + idx * 8
        custom[p:p + 5] = bytes([0x11, 0x22, 0x33, pb, mb])
        offs[name] = p
    cprefix = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(custom) << 12) | 1) + bytes(custom)

    # IMPORTANT: Track exact CDFs for any reused slot? Even simpler:
    # Why did stage3e fail? Let's check with a SINGLE simple case first and print dec_len!
    # Wait: Match 1 (len=4, dist=d1) + Lit 1 (h1, l1) + Match 2 (len=3, dist=d2) + Lit 2 (probe) + Finish (rep0_long len=23)!
    # In stage3e, why did decode_craw fail?
    # OH!! LOOK AT Match 2 in stage3e:
    # After Lit 1 (which is a literal after a match!), `state` is a LITERAL state (NOT a match state),
    # AND in a literal state `cmd=0` has cum=0, freq=4352 (OK),
    # AND after Match 2, `rep0 = d2`! Then Finish did `rep0_long len=23`,
    # AND `s1` of Match 2 was `m2_len - 2 = 1`, `pos = 5`, so `pos%4 = 1` (fresh!),
    # WAIT: Look at `Match 1` and `Match 2` `d1` and `d2`!
    # `d1 = 524288 - offs[base] = 240` -> `((240-1)>>4) = 14`, `((240-1)&15) = 15`!
    # `d2 = (524288 + 5) - (offs[pair2] + 1) = 244 - 8*idx` -> for `same` (`idx=1`): `d2 = 236` -> `d1_sym = 14` (SAME `14` as Match 1!!)!
    # When Match 1 hit `d1_sym = 14`, `dist[0][0]` ADAPTED (`cdf[13]` dropped from `14336` to `14228`, `cdf[14]` rose from `15360` to `15368`)!
    # Wait: `14 * 1024 = 14336` is STILL inside `[14228, 15368)`!
    # THEN WHY DID IT FAIL?!
    # CHECK `d1_sym` vs `slot` wrap-around!
    # Match 1 (5 syms) + Lit 1 (3 syms) + Match 2 (5 syms) + Lit 2 (3 syms) + Finish (3 syms) = 19 syms!
    # With `add_sym(0, 8192)` + `add_sym(14*1024, 1024)` + ... -> some slots had 3 symbols with slightly wrong freq,
    # causing an encoder renorm when decoder didn't renorm (or vice versa)!!
    # FIX: Use `freq = 1024` (exact!) — WAIT: on `is_match`, use `8192`; on `cmd=0`, use `4352`;
    # on `dist`, rate=7 only moves freq by ±8 (never changes renorm boundary for 3 syms in 64-bit state:
    # 33 + 10 + 10 + 10 = 63 bits < 64 bits? NO! 33 + 4 + 4 + 4 = 45 bits! Wait: `cmd=12` has `freq=256` -> 6 bits!
    # SO ZERO RENORM HAPPENS UNLESS `enc.add_sym(pv, 1)` (14 bits!) PUSHES `ps` OVER 64 BITS!).
    # WAIT A SECOND!! CHECK `ps`!!
    # `ps` is on slot `k` which ALREADY had TWO symbols before it (say `8192` (1b) + `1024` (4b)) -> 33 + 14 + 5 = 52 bits (< 64)!
    # THEN WHY DID `stage3e` FAIL?! Let's print the EXACT reason by testing a 1-step decode!
    d1 = 524288 - offs["base(p=55,m=a3)"]
    d2 = (524288 + 5) - (offs["same(p=55,m=a3)"] + 1)
    enc = RansEncoder(b"\x00" * 32)
    encode_delta(enc, 64)
    # Match 1: fresh c=0, len=4, dist=d1
    enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2 * 1024, 1024)
    enc.add_sym(((d1 - 1) >> 4) * 1024, 1024); enc.add_sym(((d1 - 1) & 15) * 1024, 1024)
    # Lit 1: matched lit (h1=5, l1=5)
    enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
    # Match 2: fresh c=0, len=3, dist=d2
    enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(1 * 1024, 1024)
    enc.add_sym(((d2 - 1) >> 4) * 1024 + 50, 900); enc.add_sym(((d2 - 1) & 15) * 1024 + 50, 900)
    # Lit 2: matched lit (h2=0, l2=0)
    enc.add_sym(8192, 8192); enc.add_sym(0, 1024); enc.add_sym(0, 1024)
    # Finish: rep0_long len=23 (s1=5)
    enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(5 * 1024, 1024)
    dec = decode_with_prefix(cprefix, enc.finish(), 64)
    print(f"  Debug sanity decode (no probe): len={len(dec)} head={dec[:16].hex() if dec else None}")
    # Also test WITHOUT Match 2 (just Match 1 + Lit 1 + Finish rep0_long len=27)!
    enc2 = RansEncoder(b"\x00" * 32)
    encode_delta(enc2, 64)
    enc2.add_sym(0, 8192); enc2.add_sym(0, 4352); enc2.add_sym(2 * 1024, 1024)
    enc2.add_sym(((d1 - 1) >> 4) * 1024, 1024); enc2.add_sym(((d1 - 1) & 15) * 1024, 1024)
    enc2.add_sym(8192, 8192); enc2.add_sym(5 * 1024, 1024); enc2.add_sym(5 * 1024, 1024)
    enc2.add_sym(0, 8192); enc2.add_sym(15360, 256); enc2.add_sym(9 * 1024, 1024)
    dec2 = decode_with_prefix(cprefix, enc2.finish(), 64)
    print(f"  Debug sanity (Match1+Lit1+Finish): len={len(dec2)} head={dec2[:16].hex() if dec2 else None}")
    # Check if Lit 1 after Match 1 was decoded as 0x55 or something else!!
    if dec2:
        print(f"    Match1 bytes (0..3): {dec2[0:4].hex()} (expected 11223355)")
        print(f"    Lit1 byte    (4)   : 0x{dec2[4]:02x} (sent hi=5, lo=5; match_byte was 0xa3!)")


if __name__ == "__main__":
    probe_62_cdfs()
    probe_matched_literal_clean()
