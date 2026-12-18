#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 4a: Black-box identification of ARM64 and x86 BCJ filters (opcodes, phases, offsets, order, edge cases)."""

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from oracle.rans_craft import RansEncoder, wrap_stream
from experiments.stage3m_verify_decoder_vs_oracle import decode_lzraven, LIT_CMD_INIT, MAT_CMD_INIT, UNIFORM, make_cdf, update_cdf


def make_coded_block_with_raw_bytes(raw_bytes: bytes, flags: int, prev_block_len: int = 0, first_block: bool = True):
    """Build a valid coded block whose pre-BCJ decoded bytes are EXACTLY `raw_bytes` (len >= 64)!
    Uses literal-only coding so it is 100% deterministic and exact!"""
    n = len(raw_bytes)
    assert n >= 64
    enc = RansEncoder(raw_bytes[-32:])
    delta = n - prev_block_len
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

    # State 0 literal-only encoding (state ALWAYS stays 0 -> lam=4 -> normal_hi + normal_lo!)
    is_match = [8192] * 4
    lit_nhi = [[list(UNIFORM) for _ in range(4)] for _ in range(4)]
    lit_nlo = [[[list(UNIFORM) for _ in range(16)] for _ in range(4)] for _ in range(4)]

    start_i = 0
    if first_block:
        enc.add_bypass(raw_bytes[0], 8)
        start_i = 1
    for i in range(start_i, n - 32):
        ps = i & 3
        p = is_match[ps]
        enc.add_sym(p, 16384 - p)
        is_match[ps] = p - (p >> 5)
        prev_b = raw_bytes[i - 1]
        p2 = prev_b >> 6
        b = raw_bytes[i]
        hi, lo = b >> 4, b & 15
        cdf_h = lit_nhi[p2][ps]
        lo_h = 0 if hi == 0 else cdf_h[hi - 1]
        enc.add_sym(lo_h, cdf_h[hi] - lo_h)
        update_cdf(cdf_h, hi, 7)
        cdf_l = lit_nlo[p2][ps][hi]
        lo_l = 0 if lo == 0 else cdf_l[lo - 1]
        enc.add_sym(lo_l, cdf_l[lo] - lo_l)
        update_cdf(cdf_l, lo, 7)

    return (flags, enc.finish())


def main():
    # 1. Test if raw/stored block (flag bit 0 = 1) applies BCJ when bits 1 or 2 are also set!
    print("=== 1. Does a RAW block (flags=0x001|0x002 or 0x001|0x004) run BCJ? ===")
    # Make 64 bytes of ARM64 BL instructions (0x94000010) and x86 CALL (0xE8 0x10 0x00 0x00 0x00)
    arm_raw = struct.pack("<16I", *([0x94000100] * 16))
    x86_raw = (b"\xe8\x00\x01\x00\x00" * 16)[:64]
    for name, buf, fl in [
        ("raw_arm_003", arm_raw, 0x003),
        ("raw_x86_005", x86_raw, 0x005),
    ]:
        dec = oracle.decode(wrap_stream([(fl, buf)]), 256)
        print(f"  {name}: dec_len={len(dec)} changed={dec != buf} first8={dec[:8].hex()}")

    # 2. Sweep ALL 256 top-bytes (0x00..0xFF) of 32-bit ARM64 words with flags=0x002!
    print("\n=== 2. ARM64 BCJ (flags=0x002): Sweep ALL 256 top bytes (0x00..0xFF) of u32 instructions! ===")
    # 256 instructions * 4 = 1024 bytes! Put instruction i = (i << 24) | 0x00123456 at offset 4*i!
    arm_sweep = bytearray()
    for top in range(256):
        arm_sweep += struct.pack("<I", (top << 24) | 0x00123456)
    blk = make_coded_block_with_raw_bytes(bytes(arm_sweep), flags=0x002)
    dec = oracle.decode(wrap_stream([blk]), 2048)
    assert len(dec) == 1024
    changed_tops = []
    for i in range(256):
        orig = (i << 24) | 0x00123456
        got, = struct.unpack_from("<I", dec, i * 4)
        if got != orig:
            changed_tops.append((i, orig, got))
    print(f"  Changed top bytes ({len(changed_tops)}):")
    for top, orig, got in changed_tops:
        print(f"    top=0x{top:02x} (pos={top*4:4d}, word_idx={top:3d}): 0x{orig:08x} -> 0x{got:08x} (diff={got - orig:+d}, imm_diff={(got & 0x03ffffff) - (orig & 0x03ffffff):+d})")

    # Also test other bits of ARM64 instructions! What about ADRP (top byte 0x90, 0xB0, 0xD0, 0xF0, bit 31=1, bits 28..24=10000)?
    # Note: in our sweep above, ALL 256 top bytes had bit 23..0 = 0x123456 (so bit 24..31 covered ALL 256 values!).
    # Wait: what about instructions that also check bits 23..0 (e.g. B.cond = 0x54xxxxxx with bit 4 == 0,
    # CBZ/CBNZ = 0x34/0x35/0xB4/0xB5, ADRP = 0x90/0xB0/0xD0/0xF0)?
    # Let's ALSO test with low 24 bits = 0x000000 AND 0xFFFFFF to catch any instruction gated on low bits!
    for low_pat in [0x000000, 0xFFFFFF, 0x000100]:
        sw = bytearray()
        for top in range(256):
            sw += struct.pack("<I", (top << 24) | low_pat)
        blk = make_coded_block_with_raw_bytes(bytes(sw), flags=0x002)
        dec = oracle.decode(wrap_stream([blk]), 2048)
        ch = [i for i in range(256) if struct.unpack_from("<I", dec, i * 4)[0] != ((i << 24) | low_pat)]
        print(f"  ARM64 sweep low=0x{low_pat:06x}: changed tops = {[f'0x{x:02x}' for x in ch]}")

    # 3. ARM64 alignment phase bits [11:10] (flags = 0x002, 0x402, 0x802, 0xC02) + multi-block base offset!
    print("\n=== 3. ARM64 BCJ alignment phases (0x002, 0x402, 0x802, 0xC02) ===")
    # Place BL (0x94001000) at byte offset `pad` (pad = 0, 1, 2, 3), surrounded by 0x00!
    for phase in range(4):
        fl = (phase << 10) | 0x002
        for pad in range(4):
            buf = bytearray(64)
            # Put 0x94001000 at offset pad + 16 (and at pad + 0)!
            struct.pack_into("<I", buf, pad, 0x94001000)
            struct.pack_into("<I", buf, pad + 16, 0x94001000)
            blk = make_coded_block_with_raw_bytes(bytes(buf), flags=fl)
            dec = oracle.decode(wrap_stream([blk]), 256)
            w0, = struct.unpack_from("<I", dec, pad)
            w1, = struct.unpack_from("<I", dec, pad + 16)
            if w0 != 0x94001000 or w1 != 0x94001000:
                print(f"  phase={phase} (flags=0x{fl:03x}) pad={pad}: at {pad}->0x{w0:08x} (diff={w0-0x94001000:+d}), at {pad+16}->0x{w1:08x} (diff={w1-0x94001000:+d})")

    # Check ARM64 wraparound of 26-bit immediate AND ADRP exact bit formula if ADRP is filtered!
    print("\n=== 4. ARM64 BCJ detailed check on all triggered opcodes & wraparound ===")
    for word in [0x94000000, 0x94000001, 0x97ffffff, 0x14000000, 0x17ffffff, 0x90000000, 0x90000020, 0xB0000000, 0xD0000000, 0xF0000000, 0x90000001]:
        buf = bytearray(64)
        for k in range(4):
            struct.pack_into("<I", buf, k * 4, word)
        # Also test at offset 0x80000 (block 1 after 512K raw)!
        blk = make_coded_block_with_raw_bytes(bytes(buf), flags=0x002)
        dec = oracle.decode(wrap_stream([blk]), 256)
        outs = [struct.unpack_from("<I", dec, k * 4)[0] for k in range(4)]
        if any(x != word for x in outs):
            print(f"  word=0x{word:08x}: pos0->0x{outs[0]:08x}, pos4->0x{outs[1]:08x}, pos8->0x{outs[2]:08x}, pos12->0x{outs[3]:08x}")

    # 5. Sweep ALL 256 opcodes (0x00..0xFF) for x86 BCJ (flags=0x004)!
    print("\n=== 5. x86 BCJ (flags=0x004): Sweep ALL 256 bytes ===")
    # Place [op, 0x10, 0x20, 0x30, 0x00, 0x00, 0x00, 0x00] (8 bytes each) for op=0..255 -> 2048 bytes!
    x86_sw = bytearray()
    for op in range(256):
        x86_sw += bytes([op, 0x10, 0x20, 0x30, 0x00, 0x90, 0x90, 0x90])
    blk = make_coded_block_with_raw_bytes(bytes(x86_sw), flags=0x004)
    dec = oracle.decode(wrap_stream([blk]), 4096)
    assert len(dec) == 2048
    for op in range(256):
        orig = x86_sw[op * 8:op * 8 + 8]
        got = dec[op * 8:op * 8 + 8]
        if got != orig:
            print(f"  op=0x{op:02x} (pos={op*8:4d}): {orig.hex()} -> {got.hex()}")

    # Also test 2-byte x86 opcodes like 0F 80..8F!
    x86_0f = bytearray()
    for op2 in range(256):
        x86_0f += bytes([0x0F, op2, 0x10, 0x20, 0x30, 0x00, 0x90, 0x90])
    blk = make_coded_block_with_raw_bytes(bytes(x86_0f), flags=0x004)
    dec = oracle.decode(wrap_stream([blk]), 4096)
    ch0f = [op2 for op2 in range(256) if dec[op2 * 8:op2 * 8 + 8] != x86_0f[op2 * 8:op2 * 8 + 8]]
    print(f"  x86 0x0F xx changed second bytes: {[f'0x{x:02x}' for x in ch0f]}")

    # Check x86 E8/E9 MSB filtering (all 256 values of 4th byte of displacement: 0x00..0xFF)!
    print("\n=== 6. x86 BCJ E8/E9 MSB byte check (all 256 values of disp byte 3) ===")
    for op in [0xE8, 0xE9]:
        sw = bytearray()
        for msb in range(256):
            sw += bytes([op, 0x44, 0x33, 0x22, msb, 0x90, 0x90, 0x90])
        blk = make_coded_block_with_raw_bytes(bytes(sw), flags=0x004)
        dec = oracle.decode(wrap_stream([blk]), 4096)
        changed_msbs = []
        for msb in range(256):
            orig_d, = struct.unpack_from("<I", sw, msb * 8 + 1)
            got_d, = struct.unpack_from("<I", dec, msb * 8 + 1)
            if got_d != orig_d:
                changed_msbs.append((msb, msb * 8, orig_d, got_d))
        print(f"  op=0x{op:02x}: {len(changed_msbs)}/256 MSBs changed; first 5 = {[(hex(m), p, hex(o), hex(g), (g-o) & 0xffffffff) for m,p,o,g in changed_msbs[:5]]}")
        if len(changed_msbs) < 256:
            print(f"    changed msb values: {[hex(m) for m,_,_,_ in changed_msbs]}")


if __name__ == "__main__":
    main()
