#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 1c: Probe exact bit/byte structure of coded block header & rANS state initialization."""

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
    # Compare payloads for n = 64..132 of 'A' with ZERO tail (b'\x00'*32)
    print("--- n = 64..70, 127, 128, 129, 255, 256, 512, 1024 with ZERO tail ---")
    for n in [64, 65, 66, 67, 68, 127, 128, 129, 255, 256, 512, 1024, 65536, 524288]:
        data = b"A" * (n - 32) + b"\x00" * 32
        flags, pl = get_payload(data)
        u0, u1, u2 = struct.unpack_from("<III", pl, 0)
        print(f"n={n:6d} (0x{n:05x}): ps={len(pl):3d} u0=0x{u0:08x} u1=0x{u1:08x} u2=0x{u2:08x}")

    # Test decoding a single coded block where we mutate EVERY byte of 64B_A+zero_tail
    print("\n--- Mutating each byte of (32*'A' + 32*0x00) payload ---")
    base_data = b"A" * 32 + b"\x00" * 32
    _, base_pl = get_payload(base_data)
    print(f"base_pl ({len(base_pl)}B): {base_pl.hex()}")
    u = struct.unpack_from(f"<{len(base_pl)//4}I", base_pl, 0)
    print("u32s:", [f"0x{x:08x}" for x in u])

    for i in range(len(base_pl)):
        pl = bytearray(base_pl)
        pl[i] ^= 1
        dec = oracle.decode(wrap_block(bytes(pl)), 4096)
        if dec == base_data:
            status = "SAME"
        elif len(dec) == 0:
            status = "REJECT"
        else:
            diffs = [(j, base_data[j] if j < len(base_data) else None, dec[j]) for j in range(len(dec)) if j >= len(base_data) or base_data[j] != dec[j]]
            status = f"len={len(dec)} n_diffs={len(diffs)} first_diffs={diffs[:4]}"
        print(f"pl[{i:2d}]^=1: {status}")

    # Specifically test bit-by-bit on bytes 0..7!
    print("\n--- Bit-by-bit mutation of bytes 0..7 ---")
    for byte_i in range(8):
        for bit_i in range(8):
            pl = bytearray(base_pl)
            pl[byte_i] ^= (1 << bit_i)
            dec = oracle.decode(wrap_block(bytes(pl)), 65536)
            if len(dec) != 64:
                print(f"byte {byte_i} bit {bit_i} (global bit {byte_i*8+bit_i:2d}): dec_len={len(dec)}")


if __name__ == "__main__":
    main()
