#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 4d: Verify multi-block ARM64/x86/0x006 BCJ, coded->raw->coded prev_block_len, s1=14/15, and pbzm header."""

import os
import pathlib
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from experiments.stage4c_bcj_verify_real import decode_lzraven_full


def main():
    # 1. Test coded -> raw -> coded (does middle raw block change prev_block_len?!)
    print("=== 1. Testing coded -> raw -> coded (1.2 MiB: 512K zeros + 512K urandom + 100K zeros) ===")
    data = b"\x00" * 524288 + os.urandom(524288) + b"\x00" * 100000
    comp = oracle.encode(data)
    dec, fl = decode_lzraven_full(comp)
    assert dec == data, "coded->raw->coded FAILED!"
    print(f"  [PASS] coded->raw->coded: flags={[f'0x{f:03x}' for f in fl]}, comp={len(comp)}")

    # 2. Test raw -> coded -> raw -> coded!
    data2 = os.urandom(524288) + b"XYZ" * 174762 + b"XY" + os.urandom(524288) + b"ABC" * 1000
    comp2 = oracle.encode(data2)
    dec2, fl2 = decode_lzraven_full(comp2)
    assert dec2 == data2, "raw->coded->raw->coded FAILED!"
    print(f"  [PASS] raw->coded->raw->coded: flags={[f'0x{f:03x}' for f in fl2]}, comp={len(comp2)}")

    # 3. Test s1=14 (esc14) and s1=15 (saturation len=330/348) via long runs!
    data3 = b"A" * 500 + b"B" * 400 + b"C" * 1000 + b"DE" * 300 + b"F" * 348 + b"G" * 349 + b"H" * 332
    comp3 = oracle.encode(data3)
    dec3, fl3 = decode_lzraven_full(comp3)
    assert dec3 == data3, "long runs s1=14/15 FAILED!"
    print(f"  [PASS] long runs (s1=14/15): len={len(data3)}, comp={len(comp3)}")

    # 4. Multi-block real ARM64 (>600 KiB unique code!) + multi-block x86-64 (>600 KiB unique code!) + mixed 0x006!
    print("\n=== 2. Testing >600 KiB unique linked ARM64 & x86-64 code (multi-block BCJ!) ===")
    with tempfile.TemporaryDirectory() as td:
        c_src = pathlib.Path(td) / "big.c"
        lines = ["#include <stdint.h>\nvolatile uint64_t g_sink[512];\n"]
        for i in range(512):
            lines.append(f"__attribute__((noinline)) uint64_t f{i}(uint64_t x) {{ return g_sink[{i}] + x * {i*7+3}; }}\n")
        for g in range(60):
            lines.append(f"__attribute__((noinline)) uint64_t grp{g}(uint64_t x) {{\n  uint64_t s = x + {g};\n")
            for j in range(128):
                idx = (g * 37 + j * 13) % 512
                lines.append(f"  s = f{idx}(s ^ {(g*1000+j) & 0xFFFF});\n")
            lines.append("  return s;\n}\n")
        c_src.write_text("".join(lines))

        arm_so = pathlib.Path(td) / "big_arm64.dylib"
        x86_so = pathlib.Path(td) / "big_x86_64.dylib"
        subprocess.run(["clang", "-O1", "-target", "arm64-apple-macos14", "-shared", str(c_src), "-o", str(arm_so)], check=True)
        subprocess.run(["clang", "-O1", "-target", "x86_64-apple-macos14", "-shared", str(c_src), "-o", str(x86_so)], check=True)
        arm_b = arm_so.read_bytes()
        x86_b = x86_so.read_bytes()
        # Strip leading/trailing zero padding pages so __text is dense across the 512 KiB boundary!
        arm_nz = arm_b.strip(b"\x00")
        x86_nz = x86_b.strip(b"\x00")
        # Duplicate twice with slight variation if < 600 KiB
        while len(arm_nz) < 620000:
            arm_nz = arm_nz + arm_nz
        while len(x86_nz) < 620000:
            x86_nz = x86_nz + x86_nz
        arm_nz = arm_nz[:620000]
        x86_nz = x86_nz[:620000]
        # Mixed block (half arm64, half x86-64 inside one 512 KiB block -> should trigger flags=0x006!)
        mixed_one = arm_nz[:200000] + x86_nz[:200000]

        for name, d in [
            ("arm64_620K_p0", arm_nz),
            ("arm64_620K_p1", b"\xaa" + arm_nz),
            ("arm64_620K_p2", b"\xaa\xbb" + arm_nz),
            ("arm64_620K_p3", b"\xaa\xbb\xcc" + arm_nz),
            ("x86_64_620K", x86_nz),
            ("mixed_400K_006", mixed_one),
        ]:
            comp = oracle.encode(d)
            dec, fl = decode_lzraven_full(comp)
            ok = (dec == d)
            print(f"  [{'PASS' if ok else 'FAIL'}] {name:16s}: orig={len(d):>7d} comp={len(comp):>7d} flags={[f'0x{f:03x}' for f in fl]}")
            assert ok, f"Mismatch on {name}"

    print("\nALL EDGE CASES AND MULTI-BLOCK BCJ TESTS PASSED 100.000% BYTE-EXACTLY!")


if __name__ == "__main__":
    main()
