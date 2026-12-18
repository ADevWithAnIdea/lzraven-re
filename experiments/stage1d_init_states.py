#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 1d: Determine exact coded block header and initial 8 rANS state layout."""

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle


def wrap_block(payload: bytes, flags: int = 0) -> bytes:
    return struct.pack("<III", 0xECCA002B, 0, (len(payload) << 12) | flags) + payload + struct.pack("<I", 0)


def get_payload(data: bytes):
    comp = oracle.encode(data)
    bhdr, = struct.unpack_from("<I", comp, 8)
    psize = bhdr >> 12
    flags = bhdr & 0xFFF
    return flags, comp[12:12 + psize]


def main():
    # 1. Check payload sizes for many small compressible 64..128B inputs
    print("--- Various 64-byte inputs ---")
    for name, prefix in [
        ("32x00", b"\x00" * 32),
        ("32x41", b"A" * 32),
        ("32xFF", b"\xff" * 32),
        ("16xAB", b"AB" * 16),
        ("8xABCD", b"ABCD" * 8),
        ("4x8B", b"01234567" * 4),
    ]:
        data = prefix + b"\x00" * 32
        flags, pl = get_payload(data)
        words = struct.unpack_from(f"<{len(pl)//4}I", pl, 0)
        print(f"{name:8s}: flags={flags} ps={len(pl):2d} words={[f'{w:08x}' for w in words]}")

    # 2. For 32x00 + tail, vary EACH of the 8 tail u32 words (w0..w7) by setting it to 0x01020304!
    print("\n--- Setting one tail u32 word at a time to 0x01020304 on (32x00 + tail) ---")
    base_data = b"\x00" * 64
    _, base_pl = get_payload(base_data)
    base_w = struct.unpack_from(f"<{len(base_pl)//4}I", base_pl, 0)
    print(f"base (ps={len(base_pl)}): {[f'{w:08x}' for w in base_w]}")
    for slot in range(8):
        tail = bytearray(32)
        struct.pack_into("<I", tail, slot * 4, 0x01020304)
        _, pl = get_payload(b"\x00" * 32 + bytes(tail))
        w = struct.unpack_from(f"<{len(pl)//4}I", pl, 0)
        diffs = [(i, f"{base_w[i]:08x}->{w[i]:08x}") for i in range(min(len(base_w), len(w))) if base_w[i] != w[i]]
        print(f"tail_u32[{slot}] = 0x01020304 (ps={len(pl)}): diffs={diffs}")

    # 3. Even simpler: set tail_u32[slot] = 1 (just +1!) and see EXACTLY what changes in the payload!
    print("\n--- Setting tail_u32[slot] = 1 (delta = +1) on (32x00 + tail) ---")
    for slot in range(8):
        tail = bytearray(32)
        struct.pack_into("<I", tail, slot * 4, 1)
        _, pl = get_payload(b"\x00" * 32 + bytes(tail))
        w = struct.unpack_from(f"<{len(pl)//4}I", pl, 0)
        diffs = [(i, w[i] - base_w[i], f"{base_w[i]:08x}->{w[i]:08x}") for i in range(min(len(base_w), len(w))) if base_w[i] != w[i]]
        print(f"tail_u32[{slot}] = 1: diffs={diffs}")

    # 4. Also test tail_u32[slot] = 0x80000000 (MSB = 1) to see where high bits go!
    print("\n--- Setting tail_u32[slot] = 0x80000000 on (32x00 + tail) ---")
    for slot in range(8):
        tail = bytearray(32)
        struct.pack_into("<I", tail, slot * 4, 0x80000000)
        _, pl = get_payload(b"\x00" * 32 + bytes(tail))
        w = struct.unpack_from(f"<{len(pl)//4}I", pl, 0)
        diffs = [(i, f"{base_w[i]:08x}->{w[i]:08x}") for i in range(min(len(base_w), len(w))) if base_w[i] != w[i]]
        print(f"tail_u32[{slot}] = 0x80000000 (ps={len(pl)}): diffs={diffs}")


if __name__ == "__main__":
    main()
