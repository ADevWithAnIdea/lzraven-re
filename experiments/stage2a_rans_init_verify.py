#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 2a: Verify exact 8-state rANS initialization and block header symbols."""

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle


class RansReader:
    def __init__(self, words):
        self.words = list(words)
        self.idx = 0
        self.st = [0] * 8
        self.slot = 0

    def _renorm(self, s):
        if self.st[s] < (1 << 32):
            if self.idx >= len(self.words):
                raise RuntimeError("EOF in renorm")
            self.st[s] = (self.st[s] << 32) | self.words[self.idx]
            self.idx += 1

    def bypass_from(self, s, nbits):
        if nbits == 0:
            return 0
        self._renorm(s)
        v = self.st[s] & ((1 << nbits) - 1)
        self.st[s] >>= nbits
        return v

    def bypass(self, nbits):
        s = self.slot
        self.slot = (self.slot + 1) & 7
        return self.bypass_from(s, nbits)

    def init_states(self):
        self.st[0] = self.words[0]
        self.idx = 1
        for i in range(1, 8):
            lo = self.bypass_from(0, 32)
            k = self.bypass_from(0, 5)
            hi = self.bypass_from(0, k)
            self.st[i] = (((1 << k) | hi) << 32) | lo
        self.slot = 0


def test_case(name, data):
    c = oracle.encode(data)
    bh, = struct.unpack_from("<I", c, 8)
    flags = bh & 0xFFF
    ps = bh >> 12
    pl = c[12:12 + ps]
    words = struct.unpack_from(f"<{ps // 4}I", pl, 0)
    r = RansReader(words)
    r.init_states()
    # Read first few bypasses to see block size encoding!
    b0 = r.bypass(5)
    b1 = r.bypass(b0) if b0 <= 24 else None
    print(f"{name:14s} (n={len(data):6d}=0x{len(data):05x}, ps={ps:4d}, init_words={r.idx:2d}): "
          f"st0_hi={r.st[0]>>32:#x} b0={b0:2d} b1={b1} (0x{b1:x} if int) "
          f"st2_lo8=0x{r.st[2]&0xff:02x}")
    # Also print st[0..7] after b0, b1 for small cases
    if len(data) <= 100 and ps == 44:
        for i in range(8):
            print(f"    st[{i}] = 0x{r.st[i]:016x}")


def main():
    for n in [64, 65, 66, 67, 127, 128, 129, 255, 256, 512, 1024, 65536, 524288]:
        test_case(f"A*{n}", b"A" * (n - 32) + b"\x00" * 32)
    test_case("32x00+tail", b"\x00" * 32 + bytes(range(0x10, 0x30)))
    test_case("32x41+0", b"A" * 32 + b"\x00" * 32)
    test_case("16xAB+0", b"AB" * 16 + b"\x00" * 32)
    test_case("8xABCD+0", b"ABCD" * 8 + b"\x00" * 32)


if __name__ == "__main__":
    main()
