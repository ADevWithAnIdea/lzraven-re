#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 3g (exact freqs): Probe all 512 literal CDFs (depths 0..4 + matched literals)."""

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


def make_raw_block(size=524288):
    out = bytearray(size)
    for i in range(0, size, 4):
        v = ((i // 4) * 2654435761) & 0xFFFFFFFF
        struct.pack_into("<I", out, i, v)
    return bytes(out)


RAW512 = make_raw_block(524288)
TERM = struct.pack("<I", 0)
UNIFORM = [1024 * (j + 1) for j in range(16)]


def probe_matched_and_depths():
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

    def decode_craw(pl, blk_len):
        dec = oracle.decode(cprefix + struct.pack("<I", len(pl) << 12) + pl + TERM, 524288 + blk_len + 64)
        return dec[524288:] if len(dec) == 524288 + blk_len else b""

    def test_matched(pair2_name, h1, l1, h2, probe_which, m2_len=3):
        d1 = 524288 - offs["base(p=55,m=a3)"]
        d2 = (524288 + 5) - (offs[pair2_name] + 4 - m2_len)
        rem = 32 - (4 + 1 + m2_len + 1)
        d1_hi, d1_lo = (d1 - 1) >> 4, (d1 - 1) & 15
        d2_hi, d2_lo = (d2 - 1) >> 4, (d2 - 1) & 15
        cdf_d1 = update_cdf(UNIFORM, d1_hi, 7)
        cdf_d2 = update_cdf(UNIFORM, d1_lo, 7)

        outs = []
        for tval in [0, 1]:
            enc = RansEncoder(b"\x00" * 32)
            encode_delta(enc, 64)
            # Match 1 (pos=0, state=0 -> match M): fresh c=0, len=4, dist=d1
            enc.add_sym(0, 8192)                 # slot 2
            enc.add_sym(0, 4352)                 # slot 3
            enc.add_sym(2 * 1024, 1024)          # slot 4
            enc.add_sym(d1_hi * 1024, 1024)      # slot 5
            enc.add_sym(d1_lo * 1024, 1024)      # slot 6
            # Lit 1 (pos=4, pos%4=0, state=M -> lit_after_match L): matched literal h1, l1
            enc.add_sym(8192, 8192)              # slot 7 (is_match[M][0]: 8192 -> 7936!)
            enc.add_sym(h1 * 1024, 1024)         # slot 0
            enc.add_sym(l1 * 1024, 1024)         # slot 1
            # Match 2 (pos=5, pos%4=1, state=L -> match M2): fresh c=0, len=m2_len, dist=d2
            enc.add_sym(0, 8192)                 # slot 2 (is_match[L][1] fresh!)
            enc.add_sym(0, 4352)                 # slot 3 (cmd_cdf[L] fresh!)
            enc.add_sym((m2_len - 2) * 1024, 1024)  # slot 4 (match_len[0][pos%4=1] fresh!)
            enc.add_sym(*sym_cf(cdf_d1, d2_hi))  # slot 5 (exact adapted dist[0][0]!)
            enc.add_sym(*sym_cf(cdf_d2, d2_lo))  # slot 6 (exact adapted dist[0][1]!)
            # Lit 2 (pos=5+m2_len, state=M2 -> L): matched literal PROBE!
            # Note: if m2_len==3, pos=8 (pos%4=0): is_match[M2][0] was hit by Lit 1 if M2 == M!
            # If M2 == M and m2_len == 3, p = 7936 -> is_match=0 is (7936, 8448)!
            # Actually slot 7 is NEVER reused after Lit 2! So (10000, 6000) works for slot 7!
            enc.add_sym(10000, 6000)             # slot 7 (last use of slot 7!)
            if probe_which == "hi":
                ps = enc.slot                    # slot 0 (last use of slot 0!)
                enc.add_sym(100, 1)
                enc.add_sym(100, 900)            # slot 1 (last use of slot 1!)
            else:
                # slot 0: h2 (last use of slot 0, so just pick inside h2!)
                enc.add_sym(h2 * 1024 + 100, 800)
                ps = enc.slot                    # slot 1 (last use of slot 1!)
                enc.add_sym(100, 1)
            # Finish (pos=6+m2_len, state=L): rep0_long len=rem
            # Note: cmd_cdf[L] was hit ONCE by Match 2 (cmd=0), so cmd=12 shifted slightly!
            # Use 15500 (safe middle of cmd=12), last use of slots 2, 3, 4!
            enc.add_sym(0, 4000)                 # slot 2
            enc.add_sym(15500, 100)              # slot 3
            enc.add_sym((rem - 18) * 1024 + 100, 800)  # slot 4
            tail = bytearray(32)
            struct.pack_into("<I", tail, ps * 4, tval)
            enc.tail_words = struct.unpack("<8I", tail)
            dec = decode_craw(enc.finish(), 64)
            if not dec:
                return None
            out_w, = struct.unpack_from("<I", dec, 32 + ps * 4)
            outs.append(out_w)
        return (outs[1] - outs[0]) & 0xFFFFFFFF

    print("=== 1. Matched lit hi_nib (Lit1 wrote h1=5, l1=5 at match=0xa3, prev=0x55, pos%4=0) ===")
    for name, _, _ in pairs[1:]:
        f = test_matched(name, 5, 5, 0, "hi", m2_len=3)
        print(f"  {name:24s} (pos%4=0): hi_nib[0] freq={f}")
    print(f"  {'same(p=55,m=a3)':24s} (pos%4=1): hi_nib[0] freq={test_matched('same(p=55,m=a3)', 5, 5, 0, 'hi', m2_len=4)}")

    print("\n=== 2. Matched lit lo_nib Case 1: h1 == match_hi (0xa) ===")
    for name in ["same(p=55,m=a3)", "diff_p_b7(p=d5,m=a3)", "diff_m_b0(p=55,m=a2)", "diff_m_b3(p=55,m=ab)", "diff_m_b4(p=55,m=b3)"]:
        m2 = [mb for n, pb, mb in pairs if n == name][0]
        f_eq = test_matched(name, 0xa, 5, m2 >> 4, "lo", m2_len=3)
        f_ne = test_matched(name, 0xa, 5, 0x5, "lo", m2_len=3)
        print(f"  {name:24s}: h2==m_hi({m2>>4:x}) -> freq={f_eq} | h2=5(!=m_hi) -> freq={f_ne}")
    print(f"  {'same(p=55,m=a3) pos%4=1':24s}: h2==m_hi(a) -> freq={test_matched('same(p=55,m=a3)', 0xa, 5, 0xa, 'lo', m2_len=4)}")

    print("\n=== 3. Matched lit lo_nib Case 2: h1 != match_hi (h1=5, match=0xa3) ===")
    for name in ["same(p=55,m=a3)", "diff_p_b6(p=15,m=a3)", "diff_p_b7(p=d5,m=a3)", "diff_m_b0(p=55,m=a2)", "diff_m_b4(p=55,m=b3)"]:
        f_same_h = test_matched(name, 5, 5, 5, "lo", m2_len=3)
        f_diff_h = test_matched(name, 5, 5, 6, "lo", m2_len=3)
        print(f"  {name:24s}: h2=5 -> freq={f_same_h} | h2=6 -> freq={f_diff_h}")
    print(f"  {'same(p=55,m=a3) pos%4=1':24s}: h2=5 -> freq={test_matched('same(p=55,m=a3)', 5, 5, 5, 'lo', m2_len=4)}")


if __name__ == "__main__":
    probe_matched_and_depths()
