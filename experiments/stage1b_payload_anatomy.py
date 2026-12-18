#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 1b: Dissect the exact layout of a coded block payload using the decoder oracle."""

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle


def wrap_block(payload: bytes, flags: int = 0) -> bytes:
    hdr = struct.pack("<II", 0xECCA002B, 0)
    bhdr = struct.pack("<I", (len(payload) << 12) | flags)
    term = struct.pack("<I", 0)
    return hdr + bhdr + payload + term


def main():
    # First check: what is the minimal valid coded block?
    # Take 64B_A encoded by Apple
    data = b"A" * 64
    comp = oracle.encode(data)
    bhdr, = struct.unpack_from("<I", comp, 8)
    psize = bhdr >> 12
    flags = bhdr & 0xFFF
    payload = bytearray(comp[12:12 + psize])
    print(f"64B_A: psize={psize}, flags=0x{flags:03x}")
    print(f"payload ({len(payload)} B): {payload.hex()}")

    # Check if block size is encoded at the start of payload!
    # Look at payloads for 64, 65, 66, ..., 80 bytes of 'A'
    print("\n--- Payload comparison for len 64..72 of 'A' ---")
    for n in [64, 65, 66, 67, 68, 70, 72, 80, 96, 100, 128, 256, 512, 1024]:
        c = oracle.encode(b"A" * n)
        bh, = struct.unpack_from("<I", c, 8)
        ps = bh >> 12
        pl = c[12:12 + ps]
        print(f"n={n:4d} (0x{n:04x}): ps={ps:3d} first8={pl[:8].hex()} bytes8..16={pl[8:16].hex()}")

    # Wait! What if we vary ONLY the last 32 bytes (tail) one byte at a time?
    print("\n--- Varying one tail byte at a time on 64B_A ---")
    base_data = bytearray(b"A" * 64)
    base_comp = oracle.encode(bytes(base_data))
    base_pl = base_comp[12:12 + (struct.unpack_from("<I", base_comp, 8)[0] >> 12)]
    for ti in range(32):
        mod = bytearray(base_data)
        mod[32 + ti] ^= 0x01
        mc = oracle.encode(bytes(mod))
        mpl = mc[12:12 + (struct.unpack_from("<I", mc, 8)[0] >> 12)]
        diffs = [(i, base_pl[i], mpl[i]) for i in range(min(len(base_pl), len(mpl))) if base_pl[i] != mpl[i]]
        print(f"tail[{ti:2d}] ^= 1 (len {len(base_pl)}->{len(mpl)}): diffs={[(i, f'{a:02x}->{b:02x}') for i, a, b in diffs]}")

    # Also test decoder oracle: change the first 4 bytes of payload!
    print("\n--- Mutating first 4 bytes of 64B_A payload ---")
    for i in range(4):
        for delta in [1, 2, -1]:
            pl = bytearray(base_pl)
            pl[i] = (pl[i] + delta) & 0xFF
            dec = oracle.decode(wrap_block(bytes(pl)), 1024)
            print(f"pl[{i}] += {delta:+d} (now 0x{pl[i]:02x}): dec_len={len(dec)} head={dec[:8]!r} tail={dec[-8:]!r}")


if __name__ == "__main__":
    main()
