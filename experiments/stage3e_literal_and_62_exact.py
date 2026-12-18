#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3e: Map exact indexing & rates of all 512 literal CDFs and all 62 length/dist CDFs."""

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


def probe_literal_run_depth_and_matched():
    print("=== 1. Literal hi_nib & lo_nib across lit_lam_ctx (0, 1, 2, 3, 4) and match_byte ===")
    # A. Check if lit_lam_ctx (run depth 1, 2, 3, 4) separates hi_nib and/or lo_nib!
    # Setup:
    #   Match 1: rep0_short len=4 (pos=4, pos%4=0, state=match -> lit_lam_ctx=0)
    #   Lit 1 (depth 0, matched lit): byte 0x55 -> now state has lit_lam_ctx=1 (pos=5)
    #   Lit 2 (depth 1): byte 0x55 -> now lit_lam_ctx=2 (pos=6)
    #   Lit 3 (depth 2): byte 0x55 -> now lit_lam_ctx=3 (pos=7)
    #   Lit 4 (depth 3): byte 0x55 -> now lit_lam_ctx=4 (pos=8, pos%4=0!)
    #   Lit 5 (depth 4): byte 0x55 -> at pos=8 (pos%4=0, prev=0x55, lit_lam_ctx=4!)
    # Compare against hitting lit0 at pos=0 (state=0, lit_lam_ctx=4, pos%4=0, prev=0x55):
    # First test: hit lit0 at pos=0 (state=0, lit_lam_ctx=4, prev=0x55, hi=5, lo=5).
    # Then emit rep0_short len=3 -> pos=4 (pos%4=0), state=match (lit_lam_ctx=0).
    # Then emit k literals (0x55) to reach depth d (at pos=4+k), wait — we want pos%4 == 0 at depth d!
    # EASY! Just make the rep0_short length = (3 - d) mod 4 -> wait: rep_short len is 2..17!
    # So to land on pos%4 == 0 at literal depth d (0, 1, 2, 3, 4) after a match:
    #   After lit0 (pos=1): emit rep0_short of length L so that (1 + L + d) % 4 == 0!
    #   L = (3 - d) % 4 + 4 (so L in 4..7, always valid for rep0_short!).
    #   Then emit d literals of 0x55 (reaching pos = 1+L+d, which is 0 mod 4!, prev_byte = 0x55!),
    #   Then PROBE hi_nib[0] AND lo_nib[0] (with hi=5) at depth d!!
    #   If depth d shares context with state 0 (depth 4), freq will be 1016; if separate, 1024!
    print("  Comparing depth d=0..4 against state-0 literal (lit_lam_ctx=4):")
    for d in range(5):
        L = ((3 - d) % 4) + 4  # 7, 6, 5, 4, 7 -> 1+L+d = 8, 8, 8, 8, 12 (all 0 mod 4!)
        for which in ["hi", "lo"]:
            rem = 32 - (1 + L + d + 1)  # 23..19 (all in 18..27 -> s1 = rem-18!)
            def build(enc, pv):
                encode_delta(enc, 64)
                # lit0 = 0x55 at pos=0 (state=0, lit_lam_ctx=4, prev=0x55)
                enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
                # rep0_short len=L (s = L-2) -> copies 0x55 L times!
                enc.add_sym(0, 8192); enc.add_sym(10240, 4352); enc.add_sym((L - 2) * 1024, 1024)
                # d literals of 0x55
                for _ in range(d):
                    enc.add_sym(8192, 8192); enc.add_sym(5 * 1024, 1024); enc.add_sym(5 * 1024, 1024)
                # Probe literal at depth d (pos%4 == 0, prev=0x55)!
                enc.add_sym(8192, 8192)
                if which == "hi":
                    ps = enc.slot; enc.add_sym(pv, 1); enc.add_sym(0, 1024)
                else:
                    enc.add_sym(5 * 1024, 1024); ps = enc.slot; enc.add_sym(pv, 1)
                # Finish: rep0_long len=rem (in state after lit -> cmd 12 is 15360..15615 in BOTH lit and mat states!)
                enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym((rem - 18) * 1024, 1024)
                return ps
            res = probe_symbol(build, 64, 100)
            print(f"    depth d={d} {which}_nib[0]: freq={res[1] if res else None} (1016=SHARED with depth 4, 1024=SEPARATE)")

    # B. Now probe MATCHED LITERAL (depth d=0, immediately after match) dependencies!
    # We need TWO matched literals in the same block, both at pos%4==0 (or check if pos%4 matters!),
    # where we control prev_byte and match_byte independently!
    # How to control prev_byte and match_byte independently?
    # Use fresh match c=0 dist=D (len=4 -> pos%4 stays 0!):
    #   Match 1: fresh dist=D1, len=4 -> writes RAW512[-D1 : -D1+4].
    #     At pos=4: prev_byte = RAW512[-D1+3], match_byte = RAW512[-D1+4] (byte at pos - D1)!
    #   Lit 1 (matched literal at pos=4): write byte (h1<<4 | l1).
    #   Match 2: fresh dist=D2, len=3 (pos becomes 8 -> pos%4==0!) -> writes RAW512[-D2+5 : -D2+8]?
    #     Actually at pos=5, dist=D2 copies from output[5 - D2 .. 7 - D2], so:
    #     At pos=8: prev_byte = output[7] = output[7 - D2], match_byte = output[8 - D2]!
    # Even cleaner: put a custom 256-byte table at the end of RAW512 so we can pick ANY (prev_byte, match_byte) pair!
    print("\n  Probing matched literal (depth=0) dependencies on pos&3, prev_byte, match_byte, hi_nib:")
    custom_raw = bytearray(RAW512)
    # Place controlled 4-byte patterns near end of custom_raw:
    # Pattern k at offset 524288 - 200 + 8*k: [0, 0, 0, prev_b, match_b, 0, 0, 0]
    # Wait: if we copy 4 bytes ending at prev_b, then the NEXT byte at that distance is match_b!
    # Let's place 16 pairs (prev_b, match_b) at known offsets!
    pairs = [
        ("base(p=55,m=a3)",       0x55, 0xa3),
        ("same(p=55,m=a3)",       0x55, 0xa3),
        ("diff_p_lo(p=50,m=a3)",  0x50, 0xa3),
        ("diff_p_b5(p=75,m=a3)",  0x75, 0xa3),
        ("diff_p_b6(p=15,m=a3)",  0x15, 0xa3),
        ("diff_p_b7(p=d5,m=a3)",  0xd5, 0xa3),
        ("diff_m_b0(p=55,m=a2)",  0x55, 0xa2),
        ("diff_m_b3(p=55,m=ab)",  0x55, 0xab),
        ("diff_m_b4(p=55,m=b3)",  0x55, 0xb3),
        ("diff_m_b5(p=55,m=83)",  0x55, 0x83),
        ("diff_m_b6(p=55,m=e3)",  0x55, 0xe3),
        ("diff_m_b7(p=55,m=23)",  0x55, 0x23),
    ]
    offsets = {}
    for idx, (name, pb, mb) in enumerate(pairs):
        pos_in_raw = 524288 - 240 + idx * 8
        custom_raw[pos_in_raw:pos_in_raw + 5] = bytes([0x11, 0x22, 0x33, pb, mb])
        offsets[name] = pos_in_raw
    craw = bytes(custom_raw)
    cprefix = struct.pack("<II", 0xECCA002B, 0) + struct.pack("<I", (len(craw) << 12) | 1) + craw

    def decode_craw(pl, blk_len):
        dec = oracle.decode(cprefix + struct.pack("<I", len(pl) << 12) + pl + TERM, 524288 + blk_len + 64)
        return dec[524288:] if len(dec) == 524288 + blk_len else b""

    def test_matched(pair2_name, h1, l1, h2, probe_which, m2_len=3):
        # Match 1 at pos=0 (len=4 -> pos=4): dist1 = 524288 - offsets[base]
        d1 = 524288 - offsets["base(p=55,m=a3)"]
        # Lit 1 at pos=4 (pos%4=0, prev=0x55, match=0xa3): writes (h1<<4 | l1)
        # Match 2 at pos=5 (len=m2_len -> pos=5+m2_len): want output[pos-1] = pb2, output[pos - d2] = mb2!
        # Copy starts at offsets[pair2] + (4 - m2_len), so dist2 = (524288 + 5) - (offsets[pair2] + 4 - m2_len)
        d2 = (524288 + 5) - (offsets[pair2_name] + 4 - m2_len)
        assert 1 <= d1 <= 256 and 1 <= d2 <= 256
        rem = 32 - (4 + 1 + m2_len + 1)  # for m2_len=3 -> rem=23
        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, 64)
            # Match 1: fresh c=0, len=4 (s1=2), dist=d1
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(2 * 1024, 1024)
            enc.add_sym(((d1 - 1) >> 4) * 1024, 1024); enc.add_sym(((d1 - 1) & 15) * 1024, 1024)
            # Lit 1 (matched literal): h1, l1
            enc.add_sym(8192, 8192); enc.add_sym(h1 * 1024, 1024); enc.add_sym(l1 * 1024, 1024)
            # Match 2: fresh c=0, len=m2_len (s1=m2_len-2), dist=d2
            enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym((m2_len - 2) * 1024, 1024)
            enc.add_sym(((d2 - 1) >> 4) * 1024, 1024); enc.add_sym(((d2 - 1) & 15) * 1024, 1024)
            # Lit 2 (matched literal PROBE!)
            enc.add_sym(8192, 8192)
            if probe_which == "hi":
                ps = enc.slot; enc.add_sym(100, 1); enc.add_sym(0, 1024)
            else:
                enc.add_sym(h2 * 1024, 1024); ps = enc.slot; enc.add_sym(100, 1)
            # Finish: rep0_long len=rem
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym((rem - 18) * 1024, 1024)
            tail = bytearray(32)
            struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = decode_craw(enc.finish(), 64)
            if not dec:
                return None
            out_w, = struct.unpack_from("<I", dec, 32 + ps * 4)
            outs.append(out_w)
        return (outs[1] - outs[0]) & 0xFFFFFFFF

    print("  [Matched lit hi_nib] (Lit1 wrote h1=5, l1=5 at match=0xa3, prev=0x55, pos%4=0):")
    for name, _, _ in pairs[1:]:
        f = test_matched(name, 5, 5, 0, "hi", m2_len=3)
        print(f"    {name:24s} (pos%4=0): hi_nib[0] freq={f}")
    f_pos1 = test_matched("same(p=55,m=a3)", 5, 5, 0, "hi", m2_len=4)
    print(f"    same(p=55,m=a3)          (pos%4=1): hi_nib[0] freq={f_pos1}")

    print("\n  [Matched lit lo_nib] Case 1: h1 == match_hi (0xa) -> matched high nibble!")
    for name in ["same(p=55,m=a3)", "diff_p_b7(p=d5,m=a3)", "diff_m_b0(p=55,m=a2)", "diff_m_b3(p=55,m=ab)", "diff_m_b4(p=55,m=b3)"]:
        # Test with h2 == match_hi2 vs h2 != match_hi2!
        m2 = [mb for n, pb, mb in pairs if n == name][0]
        f_eq = test_matched(name, 0xa, 5, m2 >> 4, "lo", m2_len=3)
        f_ne = test_matched(name, 0xa, 5, 0x5, "lo", m2_len=3)
        print(f"    {name:24s}: h2==m_hi({m2>>4:x}) -> freq={f_eq} | h2=5(!=m_hi) -> freq={f_ne}")

    print("\n  [Matched lit lo_nib] Case 2: h1 != match_hi (h1=5, match=0xa3)!")
    for name in ["same(p=55,m=a3)", "diff_p_b7(p=d5,m=a3)", "diff_m_b0(p=55,m=a2)", "diff_m_b4(p=55,m=b3)"]:
        f_same_h = test_matched(name, 5, 5, 5, "lo", m2_len=3)
        f_diff_h = test_matched(name, 5, 5, 6, "lo", m2_len=3)
        print(f"    {name:24s}: h2=5 -> freq={f_same_h} | h2=6 -> freq={f_diff_h}")


def probe_length_ladder_subcontexts():
    print("\n=== 2. Length ladder subcontexts (esc10, rung2, esc14) for match_len vs rep_long ===")
    # Check:
    # - Are match_len and rep_long completely separate ladders?
    # - Are esc10, rung2, esc14 indexed by posState (pos & 3) or s1 (11,12,13,14) or shared?
    # - What is the adaptation rate (6 vs 7) of esc10, rung2, esc14?
    # Test A: rep_long esc10!
    # Hit 1: rep0_long len=32 (v=14 -> s1=10, esc10=4 -> 32%4==0!)
    # Hit 2: rep0_long len=28 (v=10 -> s1=10, PROBE esc10=0!) -> blk_len = 32+32+28 = 92!
    # Also test Hit 1 len=30 (v=12 -> s1=10, esc10=2 -> 30%4==2!) -> check if pos%4 matters for esc10!
    for l1 in [30, 32]:
        def build(enc, pv):
            blk = 32 + l1 + 28
            encode_delta(enc, blk)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(10 * 1024, 1024); enc.add_sym((l1 - 28) * 1024, 1024)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(10 * 1024 + 50, 900)
            ps = enc.slot; enc.add_sym(pv, 1)
            return ps
        res = probe_symbol(build, 32 + l1 + 28, 100)
        print(f"  rep_long esc10 after l1={l1} (pos%4={l1%4}): freq={res[1] if res else None} (1008=rate6, 1016=rate7, 1024=diff ctx)")

    # Test B: rep_long rung2! Check if s1=11, 12, 13, 14 share rung2 or separate, and pos%4!
    # Hit 1: rep0_long s1=11, rung2=4 (v = 16*11+4-150 = 30 -> len=48, 48%4==0!)
    # Hit 2: rep0_long s1=s2, PROBE rung2=0!
    for s2, l1_adj in [(11, 48), (11, 46), (12, 48), (13, 48), (14, 48)]:
        r1 = l1_adj - 18 - (16 * 11 - 150)  # 4 or 2
        l2 = 18 + (16 * s2 - 150)
        def build(enc, pv):
            blk = 32 + l1_adj + l2
            encode_delta(enc, blk)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(11 * 1024, 1024); enc.add_sym(r1 * 1024, 1024)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(s2 * 1024 + 50, 900)
            if s2 == 14:
                enc.add_sym(0, 1024)  # esc14 = 0
            ps = enc.slot; enc.add_sym(pv, 1)
            return ps
        res = probe_symbol(build, 32 + l1_adj + l2, 100)
        print(f"  rep_long rung2 (hit s1=11 len={l1_adj}, pos%4={l1_adj%4}) -> probe s1={s2}: freq={res[1] if res else None}")

    # Test C: rep_long esc14!
    # Hit 1: s1=14, esc14=3, rung2=0 -> v = 16*(14+3)-150 = 122 -> len = 140 (140%4==0!)
    # Hit 2: s1=14, PROBE esc14=0, rung2=0 -> len = 92!
    for r1_pos in [0, 2]:  # len = 140 (pos%4=0) vs 142 (pos%4=2)
        l1 = 140 + r1_pos
        def build(enc, pv):
            blk = 32 + l1 + 92
            encode_delta(enc, blk)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(14 * 1024, 1024)
            enc.add_sym(3 * 1024, 1024); enc.add_sym(r1_pos * 1024, 1024)
            enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(14 * 1024 + 50, 900)
            ps = enc.slot; enc.add_sym(pv, 1)
            enc.add_sym(0, 1024)
            return ps
        res = probe_symbol(build, 32 + l1 + 92, 100)
        print(f"  rep_long esc14 (hit len={l1}, pos%4={l1%4}): freq={res[1] if res else None}")

    # Test D: Do rep_long and match_len share esc10 / rung2 / esc14, or are they separate?
    # Hit 1: rep0_long len=32 (s1=10, esc10=4, pos%4=0)
    # Hit 2: fresh match c=0, len=12 (v=10 -> s1=10, PROBE esc10=0)!
    def build_shared_esc10(enc, pv):
        blk = 32 + 32 + 12
        encode_delta(enc, blk)
        enc.add_sym(0, 8192); enc.add_sym(15360, 256); enc.add_sym(10 * 1024, 1024); enc.add_sym(4 * 1024, 1024)
        enc.add_sym(0, 8192); enc.add_sym(0, 4352); enc.add_sym(10 * 1024, 1024)
        ps = enc.slot; enc.add_sym(pv, 1)
        enc.add_sym(0, 1024); enc.add_sym(0, 1024)
        return ps
    res = probe_symbol(build_shared_esc10, 32 + 32 + 12, 100)
    print(f"  match_len esc10 after rep_long esc10: freq={res[1] if res else None} (1024=SEPARATE!)")


if __name__ == "__main__":
    probe_literal_run_depth_and_matched()
    probe_length_ladder_subcontexts()
