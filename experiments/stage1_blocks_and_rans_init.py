#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 1: Probe block framing, raw/stored blocks, minimal coded blocks, and rANS initial/tail state."""

import os
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle


def parse_blocks(comp: bytes):
    magic, params = struct.unpack_from("<II", comp, 0)
    off = 8
    blocks = []
    while off + 4 <= len(comp):
        hdr, = struct.unpack_from("<I", comp, off)
        off += 4
        if hdr == 0:
            blocks.append(("TERM", 0, 0, b""))
            break
        psize = hdr >> 12
        flags = hdr & 0xFFF
        payload = comp[off:off + psize]
        off += psize
        blocks.append(("BLOCK", psize, flags, payload))
    return magic, params, blocks, comp[off:]


def main():
    cases = [
        ("1B_A", b"A"),
        ("32B_A", b"A" * 32),
        ("63B_A", b"A" * 63),
        ("64B_A", b"A" * 64),
        ("65B_A", b"A" * 65),
        ("80B_A", b"A" * 80),
        ("100B_A", b"A" * 100),
        ("128B_A", b"A" * 128),
        ("200B_A", b"A" * 200),
        ("64B_inc", bytes(range(64))),
        ("100B_inc_rep", bytes(range(32)) * 4),
        ("64B_rand", os.urandom(64)),
        ("1024B_rand", os.urandom(1024)),
        ("512KiB_A", b"A" * (512 * 1024)),
        ("512KiB+1_A", b"A" * (512 * 1024 + 1)),
        ("512KiB+64_A", b"A" * (512 * 1024 + 64)),
    ]

    for name, data in cases:
        comp = oracle.encode(data)
        dec = oracle.decode(comp, len(data) + 64)
        assert dec == data, f"roundtrip failed on {name}"
        magic, params, blocks, trailing = parse_blocks(comp)
        print(f"=== {name} (len={len(data)}, comp={len(comp)}, trailing={len(trailing)}) ===")
        for kind, psize, flags, payload in blocks:
            print(f"  {kind}: psize={psize} flags=0x{flags:03x}")
            if kind == "BLOCK" and (flags & 1) == 0 and psize <= 160:
                print(f"    hex: {payload.hex()}")
                # Inspect first 16 u32s / 8 u64s
                n_u32 = len(payload) // 4
                words = struct.unpack_from(f"<{n_u32}I", payload, 0)
                print(f"    u32s ({n_u32}): {[f'0x{w:08x}' for w in words]}")

    # Now probe coded block minimal structure directly with the DECODER oracle!
    # Hypothesis from SPEC.md:
    # A coded block starts with some header or initial 8 rANS states (u64 each? or u32?)
    # And the last 32 bytes come from st[0..7] low 32 bits!
    # Let's check a 100-byte coded block of "0123..." tail vs prefix!
    print("\n=== Tail extraction test ===")
    tail32 = bytes(range(0x80, 0xA0))  # unique 32-byte tail
    for prefix_len in [32, 33, 40, 68, 200]:
        data = b"A" * prefix_len + tail32
        comp = oracle.encode(data)
        _, _, blocks, _ = parse_blocks(comp)
        for kind, psize, flags, payload in blocks:
            if kind == "BLOCK":
                print(f"prefix_len={prefix_len} total={len(data)} psize={psize} flags=0x{flags:03x}")
                if (flags & 1) == 0:
                    words = struct.unpack_from(f"<{psize//4}I", payload, 0)
                    print(f"  words ({len(words)}): {[f'0x{w:08x}' for w in words[:24]]}")
                    if len(words) > 24:
                        print(f"  tail words: {[f'0x{w:08x}' for w in words[-8:]]}")


if __name__ == "__main__":
    main()
