#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 4b: Exact black-box specification of ARM64 and x86 BCJ filters (opcodes, ranges, offsets, ordering, boundaries)."""

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from oracle.rans_craft import wrap_stream


def run_raw_bcj(data: bytes, flags: int, prefix_blocks=None) -> bytes:
    blks = list(prefix_blocks or [])
    blks.append((flags | 1, data))
    total = sum(len(b) for _, b in blks)
    dec = oracle.decode(wrap_stream(blks), total + 64)
    assert len(dec) == total, f"decode failed flags=0x{flags:03x} len={len(data)}"
    return dec[total - len(data):]


def main():
    # 1. Exact < 64 byte threshold for ARM64 & x86
    print("=== 1. Minimum block length for BCJ ===")
    for n in [60, 61, 62, 63, 64, 65]:
        arm = (struct.pack("<I", 0x94001000) * 20)[:n]
        x86 = (b"\xe8\x00\x10\x00\x00" * 20)[:n]
        da = run_raw_bcj(arm, 0x002)
        dx = run_raw_bcj(x86, 0x004)
        print(f"  len={n}: arm_changed={da != arm}, x86_changed={dx != x86}")

    # 2. ARM64 BL exact range/mask check!
    print("\n=== 2. ARM64 BL (0x94..0x97) exact range/mask ===")
    # Test imm26 across bit patterns!
    # Wait: earlier 0x94000000 changed, 0x94123456 changed, 0x94ffffff did NOT change!
    # Sweep imm26 high bits (bits [25:20], 64 values) at pos = 4 (so diff = -1 if triggered)!
    buf = bytearray(64 * 4)
    for k in range(64):
        w = 0x94000000 | (k << 20)
        struct.pack_into("<I", buf, k * 4, w)
    dec = run_raw_bcj(bytes(buf), 0x002)
    trig = []
    for k in range(64):
        orig = 0x94000000 | (k << 20)
        got, = struct.unpack_from("<I", dec, k * 4)
        if got != orig:
            trig.append((k, hex(orig), hex(got), ((got - orig) & 0x03FFFFFF)))
    print(f"  BL bits[25:20] triggered ({len(trig)}/64): k={[t[0] for t in trig]}")
    # Check exact threshold around boundary!
    # Test top byte 0x94..0x97 with low bits = 0x000000, 0x7fffff, 0x800000, 0xffffff!
    for w in [0x94000000, 0x943fffff, 0x94400000, 0x947fffff, 0x94800000, 0x94ffffff,
              0x95000000, 0x96ffffff, 0x97000000, 0x977fffff, 0x97800000, 0x97bfffff, 0x97c00000, 0x97ffffff]:
        b = struct.pack("<16I", *([w] * 16))
        d = run_raw_bcj(b, 0x002)
        g1, = struct.unpack_from("<I", d, 4)
        print(f"  BL w=0x{w:08x} at pos=4 -> 0x{g1:08x} (changed={g1 != w})")

    # 3. ARM64 ADRP exact range/mask and bit-mapping + page offset check!
    print("\n=== 3. ARM64 ADRP (0x90/0xB0/0xD0/0xF0) exact bit permutation & page offset ===")
    # Test single bits in ADRP word (bits 5..23 and 29..30) at pos=0 and pos=4096 (page=1) and pos=8192 (page=2) and block 1 (base=0x80000, page=128)!
    # Make a 16384-byte block so we can test pos=0, 4092, 4096, 8192, 12288!
    buf = bytearray(16384)
    for pos in [0, 4, 4092, 4096, 4100, 8192, 12288]:
        struct.pack_into("<I", buf, pos, 0x90000000)
    dec = run_raw_bcj(bytes(buf), 0x002)
    for pos in [0, 4, 4092, 4096, 4100, 8192, 12288]:
        g, = struct.unpack_from("<I", dec, pos)
        # Extract ARM64 ADRP signed 21-bit imm: ((g>>5)&0x7ffff)<<2 | ((g>>29)&3)
        imm21 = (((g >> 5) & 0x7FFFF) << 2) | ((g >> 29) & 3)
        if imm21 >= (1 << 20): imm21 -= (1 << 21)
        print(f"  ADRP 0x90000000 at pos={pos:5d} (page={pos>>12}): got=0x{g:08x} (imm21={imm21:+d})")

    # Test single-bit mapping of ADRP at pos=0!
    print("  ADRP single-bit mapping at pos=0 (orig = 0x90000000 | (1<<bit)):")
    buf = bytearray(64 * 4)
    for bit in list(range(0, 24)) + [29, 30]:
        # Put at pos=0 using separate 64B call so pos=0 always!
        b = bytearray(64)
        w = 0x90000000 | (1 << bit)
        struct.pack_into("<I", b, 0, w)
        d = run_raw_bcj(bytes(b), 0x002)
        g, = struct.unpack_from("<I", d, 0)
        imm21 = (((g >> 5) & 0x7FFFF) << 2) | ((g >> 29) & 3)
        if imm21 >= (1 << 20): imm21 -= (1 << 21)
        print(f"    bit {bit:2d} (0x{w:08x}) -> 0x{g:08x} (Rd={g&31}, imm21={imm21:+d} = 0x{imm21 & 0x1fffff:06x})")

    # Check ADRP range/mask (does ADRP trigger for ALL bits[23:5] and [30:29], or only a subrange?!)
    print("  ADRP range check (high bits [23:20] and [30:29] at pos=4096):")
    for top in [0x90, 0xB0, 0xD0, 0xF0]:
        for b23_20 in [0x0, 0x1, 0x3, 0x4, 0x7, 0x8, 0xC, 0xE, 0xF]:
            b = bytearray(8192)
            w = (top << 24) | (b23_20 << 20)
            struct.pack_into("<I", b, 4096, w)
            d = run_raw_bcj(bytes(b), 0x002)
            g, = struct.unpack_from("<I", d, 4096)
            if g != w:
                # decode imm21
                imm21 = (((g >> 5) & 0x7FFFF) << 2) | ((g >> 29) & 3)
                if imm21 >= (1 << 20): imm21 -= (1 << 21)
                print(f"    top=0x{top:02x} b23..20=0x{b23_20:x} (0x{w:08x}) -> 0x{g:08x} (imm21={imm21:+d})")
            else:
                print(f"    top=0x{top:02x} b23..20=0x{b23_20:x} (0x{w:08x}) -> UNCHANGED")

    # 4. ARM64 multi-block base offset & phase interaction!
    print("\n=== 4. ARM64 multi-block (after 512 KiB raw block, base=0x80000) & phases ===")
    raw512 = b"\x00" * 524288
    for phase in range(4):
        fl = (phase << 10) | 0x002
        b = bytearray(64)
        struct.pack_into("<I", b, phase, 0x94000000)
        struct.pack_into("<I", b, phase + 16, 0x90000000)
        d = run_raw_bcj(bytes(b), fl, prefix_blocks=[(1, raw512)])
        g_bl, = struct.unpack_from("<I", d, phase)
        g_adrp, = struct.unpack_from("<I", d, phase + 16)
        imm_bl = g_bl & 0x03FFFFFF
        if imm_bl >= (1 << 25): imm_bl -= (1 << 26)
        imm_adrp = (((g_adrp >> 5) & 0x7FFFF) << 2) | ((g_adrp >> 29) & 3)
        if imm_adrp >= (1 << 20): imm_adrp -= (1 << 21)
        print(f"  block1 phase={phase}: BL@0x80000+{phase} -> imm26={imm_bl:+d} (0x{g_bl:08x}) | ADRP@0x80000+{phase+16} -> imm21={imm_adrp:+d} (0x{g_adrp:08x})")

    # 5. x86 BCJ exact details: cursor advance (overlapping E8), end-of-block boundary, sign/wraparound, block1 base!
    print("\n=== 5. x86 BCJ (flags=0x004) exact behavior ===")
    # A. Overlapping E8: put E8 E8 00 00 00 00 ... (does the 2nd E8 get processed or skipped because i += 5?)
    b = bytearray(b"\x90" * 64)
    b[0:6] = bytes([0xE8, 0xE8, 0x00, 0x00, 0x00, 0x00])
    d = run_raw_bcj(bytes(b), 0x004)
    print(f"  x86 overlap E8 E8 00 00 00 00 -> {d[:8].hex()}")

    # B. E8 where MSB is NOT 0x00/0xFF (say 0x01), followed immediately by another E8 at byte 1!
    b = bytearray(b"\x90" * 64)
    b[0:6] = bytes([0xE8, 0xE8, 0x00, 0x00, 0x01, 0x00])
    d = run_raw_bcj(bytes(b), 0x004)
    print(f"  x86 non-matching E8 followed by E8: {b[:8].hex()} -> {d[:8].hex()}")

    # C. End-of-block boundary: place E8 00 00 10 00 at offset 58, 59, 60 (of 64-byte block)!
    for off in [57, 58, 59, 60]:
        b = bytearray(b"\x90" * 64)
        pat = bytes([0xE8, 0x00, 0x00, 0x10, 0x00])
        b[off:off + len(pat)] = pat[:64 - off]
        d = run_raw_bcj(bytes(b), 0x004)
        print(f"  x86 end-of-block off={off} (rem={64-off}): changed={d != b} got={d[off:].hex()}")

    # D. Sign & wraparound across 0x000000 / 0xFFFFFF!
    for pos, disp_bytes in [
        (0, bytes([0x00, 0x00, 0x00, 0x00])),
        (0, bytes([0x00, 0x00, 0x01, 0x00])),
        (0, bytes([0xFF, 0xFF, 0xFF, 0xFF])),
        (0, bytes([0x00, 0x00, 0x00, 0xFF])),
        (16, bytes([0x00, 0x00, 0x10, 0x00])),
        (16, bytes([0x00, 0x00, 0x10, 0xFF])),
        (16, bytes([0x00, 0x00, 0x00, 0x00])),
    ]:
        b = bytearray(b"\x90" * 64)
        b[pos:pos + 5] = bytes([0xE8]) + disp_bytes
        d = run_raw_bcj(bytes(b), 0x004)
        print(f"  x86 pos={pos:2d} disp={disp_bytes.hex()} -> {d[pos+1:pos+5].hex()}")

    # E. x86 block 1 base offset (after 512 KiB = 0x80000 raw block)!
    b = bytearray(b"\x90" * 64)
    b[0:5] = bytes([0xE8, 0x10, 0x00, 0x00, 0x00])  # BE 24-bit = 0x100000!
    d = run_raw_bcj(bytes(b), 0x004, prefix_blocks=[(1, raw512)])
    val_le, = struct.unpack_from("<I", d, 1)
    print(f"  x86 block1 pos=0x80000 disp=10000000 -> {d[1:5].hex()} (le=0x{val_le:08x}, 0x100000 - 0x80000 = 0x{0x100000-0x80000:08x})")

    # 6. Combined flags = 0x006 (BOTH ARM64 and x86)! Which inverse filter runs FIRST?
    print("\n=== 6. Combined flags=0x006: Filter order (ARM64 vs x86) ===")
    # Place bytes at pos=4: `e8 00 00 94` (if ARM64 runs first, top byte 0x94 triggers BL and changes byte 0 from 0xe8 to 0xe7,
    # so x86 won't see 0xE8! If x86 runs first, 0xE8 with byte 4 = 0x00 triggers x86 and changes bytes 1..3!)
    b = bytearray(b"\x00" * 64)
    b[4:9] = bytes([0xE8, 0x00, 0x00, 0x94, 0x00])
    d_arm_only = run_raw_bcj(bytes(b), 0x002)
    d_x86_only = run_raw_bcj(bytes(b), 0x004)
    d_both = run_raw_bcj(bytes(b), 0x006)
    print(f"  orig     : {b[4:10].hex()}")
    print(f"  arm only : {d_arm_only[4:10].hex()}")
    print(f"  x86 only : {d_x86_only[4:10].hex()}")
    print(f"  both 006 : {d_both[4:10].hex()}")
    # Also test: apply arm then x86 vs x86 then arm!
    d_arm_then_x86 = run_raw_bcj(d_arm_only, 0x004)
    d_x86_then_arm = run_raw_bcj(d_x86_only, 0x002)
    print(f"  arm->x86 : {d_arm_then_x86[4:10].hex()} (matches both={d_both == d_arm_then_x86})")
    print(f"  x86->arm : {d_x86_then_arm[4:10].hex()} (matches both={d_both == d_x86_then_arm})")


if __name__ == "__main__":
    main()
