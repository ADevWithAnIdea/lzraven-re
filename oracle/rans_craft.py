# SPDX-License-Identifier: GPL-2.0-or-later
"""Clean-room rANS block builder/parser for active black-box oracle probing."""

import struct


class RansEncoder:
    """Minimal backward rANS encoder matching the observed 8-state LZRAVEN layout.

    Records operations in forward decode order, then encodes backwards into
    st[0..7] + renorm u32 stream, and packs the 8-state initialization header.
    """

    def __init__(self, tail_bytes: bytes = b"\x00" * 32):
        assert len(tail_bytes) == 32
        self.tail_words = struct.unpack("<8I", tail_bytes)
        self.ops = []  # list of (slot, kind, args)
        self.slot = 0

    def add_bypass(self, val: int, nbits: int):
        s = self.slot
        self.slot = (self.slot + 1) & 7
        if nbits > 0:
            self.ops.append((s, "bypass", (val, nbits)))

    def add_sym(self, cum: int, freq: int):
        s = self.slot
        self.slot = (self.slot + 1) & 7
        self.ops.append((s, "sym", (cum, freq)))

    def finish(self) -> bytes:
        st = [(1 << 32) | w for w in self.tail_words]
        renorm = []  # emitted in reverse, will be reversed at end

        for s, kind, args in reversed(self.ops):
            x = st[s]
            if kind == "bypass":
                val, nbits = args
                # Decoder does: if x < 2^32: x = (x<<32)|w; val = x & mask; x >>= nbits
                # Encoder inverse: renorm while x >= (1 << (64 - nbits))
                limit = 1 << (64 - nbits)
                while x >= limit:
                    renorm.append(x & 0xFFFFFFFF)
                    x >>= 32
                x = (x << nbits) | val
            elif kind == "sym":
                cum, freq = args
                # Decoder: if x < 2^32: x = (x<<32)|w; x = freq*(x>>14) + (x&0x3fff) - cum
                # Encoder: renorm while x >= freq * 2^50 (since M=2^14, L=2^32, b=2^32 -> max = freq * 2^(64-14))
                limit = freq << 50
                while x >= limit:
                    renorm.append(x & 0xFFFFFFFF)
                    x >>= 32
                q, r = divmod(x, freq)
                x = (q << 14) + r + cum
            st[s] = x

        # Now pack st[1..7] backwards into st[0] using bypasses!
        # Decoder does for i in 1..7:
        #   lo = bypass_from(0, 32)
        #   k  = bypass_from(0, 5)
        #   hi = bypass_from(0, k)
        # So encoder encodes in reverse: i = 7 down to 1: hi, k, lo!
        x0 = st[0]

        def enc_bypass0(val: int, nbits: int):
            nonlocal x0
            if nbits == 0:
                return
            limit = 1 << (64 - nbits)
            while x0 >= limit:
                renorm.append(x0 & 0xFFFFFFFF)
                x0 >>= 32
            x0 = (x0 << nbits) | val

        for i in range(7, 0, -1):
            xi = st[i]
            lo = xi & 0xFFFFFFFF
            hi_full = xi >> 32
            assert hi_full >= 1, f"st[{i}] < 2^32: {xi:#x}"
            k = hi_full.bit_length() - 1
            hi = hi_full & ((1 << k) - 1)
            enc_bypass0(hi, k)
            enc_bypass0(k, 5)
            enc_bypass0(lo, 32)

        # Wait: decoder starts with st[0] = words[0] (a single u32!)
        # So x0 MUST fit in 32 bits (< 2^32)! Renormalize x0 until x0 < 2^32!
        while x0 >= (1 << 32):
            renorm.append(x0 & 0xFFFFFFFF)
            x0 >>= 32
        renorm.append(x0)

        renorm.reverse()
        return struct.pack(f"<{len(renorm)}I", *renorm)


def wrap_stream(blocks) -> bytes:
    """Wrap list of (flags, payload) into a complete LZRAVEN stream."""
    out = bytearray(struct.pack("<II", 0xECCA002B, 0))
    for flags, pl in blocks:
        out += struct.pack("<I", (len(pl) << 12) | (flags & 0xFFF))
        out += pl
    out += struct.pack("<I", 0)
    return bytes(out)
