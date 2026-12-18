#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 2b: Probe block-size bit0 flag, initial command CDFs, binary polarity, and adaptation rules."""

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from oracle.rans_craft import RansEncoder, wrap_stream


def encode_block_size(enc: RansEncoder, block_len: int, is_first_coded: int):
    v = (block_len << 1) | (is_first_coded & 1)
    nbits = v.bit_length() - 1
    enc.add_bypass(nbits, 5)
    enc.add_bypass(v & ((1 << nbits) - 1), nbits)


def main():
    # 1. Verify our RansEncoder reproduces Apple's EXACT 44-byte payload for 32*'A' + 32*0x00!
    enc = RansEncoder(b"\x00" * 32)
    encode_block_size(enc, 64, 1)
    enc.add_bypass(0x41, 8)        # first literal 'A'
    enc.add_sym(0, 8192)           # is_match = 1
    enc.add_sym(15360, 256)        # cmd 12 (rep0_long)
    enc.add_sym(10 * 1024, 1024)   # len ladder s1 = 10
    enc.add_sym(3 * 1024, 1024)    # esc10 = 3 -> len = 18 + 13 = 31
    pl = enc.finish()

    apple_c = oracle.encode(b"A" * 32 + b"\x00" * 32)
    bh, = struct.unpack_from("<I", apple_c, 8)
    apple_pl = apple_c[12:12 + (bh >> 12)]
    print("Crafted payload == Apple payload:", pl == apple_pl)
    if pl != apple_pl:
        print("  crafted:", pl.hex())
        print("  apple  :", apple_pl.hex())
    dec = oracle.decode(wrap_stream([(0, pl)]), 256)
    print("Oracle decode of crafted matches:", dec == b"A" * 32 + b"\x00" * 32)

    # 2. Check bit 0 of block size (is_first_coded) on a 2-block stream (512KiB + 64B)!
    print("\n--- Checking multi-block header bit 0 ---")
    two_blk = oracle.encode(b"A" * (512 * 1024 + 64))
    off = 8
    bi = 0
    while off + 4 <= len(two_blk):
        bh, = struct.unpack_from("<I", two_blk, off)
        off += 4
        if bh == 0:
            break
        ps = bh >> 12
        fl = bh & 0xFFF
        bpl = two_blk[off:off + ps]
        off += ps
        # Parse with RansReader
        from experiments.stage2a_rans_init_verify import RansReader
        words = struct.unpack_from(f"<{ps // 4}I", bpl, 0)
        r = RansReader(words)
        r.init_states()
        b0 = r.bypass(5)
        b1 = r.bypass(b0)
        val = (1 << b0) | b1
        print(f"  block {bi}: ps={ps} flags=0x{fl:03x} b0={b0} b1=0x{b1:x} -> n={val>>1}, bit0={val&1}")
        bi += 1

    # 3. Probe what bit0=0 vs bit0=1 means on block 0 by crafting a block with bit0=0!
    print("\n--- Testing bit0=0 on block 0 ---")
    for first_byte_bypass in [False, True]:
        enc = RansEncoder(b"\x00" * 32)
        encode_block_size(enc, 64, 0)
        if first_byte_bypass:
            enc.add_bypass(0x41, 8)
        # Try decoding with oracle:
        # Wait: if bit0=0 means no raw first byte, then slot 2 is is_match!
        enc.add_sym(0, 8192)
        enc.add_sym(15360, 256)
        enc.add_sym(10 * 1024, 1024)
        enc.add_sym(4 * 1024, 1024)  # len = 32
        p = enc.finish()
        d = oracle.decode(wrap_stream([(0, p)]), 256)
        print(f"  bit0=0 first_byte_bypass={first_byte_bypass}: dec_len={len(d)} head={d[:8]!r}")

    # 4. EXTRACT THE ENTIRE INITIAL COMMAND CDF (lit_state_count * 256) BY SWEEPING slot 4!
    # In block 0:
    #   slot 0: b0=7 (5b)
    #   slot 1: b1=(64<<1)|1 & 0x7f (7b)
    #   slot 2: first literal byte = 0x41 ('A') (8b)
    #   slot 3: is_match = 1 -> cum=0, freq=8192 (if is_match=1 is [0, p))
    #           Wait: let's check BOTH [0, 8192) and [8192, 16384)!
    print("\n--- Checking binary is_match polarity ---")
    for cum in [0, 8191, 8192, 16383]:
        # Make a 64B block with first literal 'A', then probe slot 3 with value `cum` (freq=1)
        # If slot 3 is match, slot 4..6 are cmd+len; if literal, slot 4..5 are nibbles!
        enc = RansEncoder(b"\x00" * 32)
        encode_block_size(enc, 64, 1)
        enc.add_bypass(0x41, 8)
        enc.add_sym(cum, 1)
        enc.add_sym(15360, 256)
        enc.add_sym(10 * 1024, 1024)
        enc.add_sym(3 * 1024, 1024)
        d = oracle.decode(wrap_stream([(0, enc.finish())]), 256)
        print(f"  is_match val={cum:5d}: dec_len={len(d)} head={d[:8]!r}")

    # 5. Sweep slot 4 (command symbol in state=0, which is a literal state!) across 0..16383!
    # Wait: how do we distinguish which command c in 0..15 was decoded?
    # Better: make block len = 64, first literal = 0x41, then for each value v in range(0, 16384, 64),
    # encode: is_match=1, cmd=v (freq=1), then encode enough trailing symbols or inspect what happens!
    # Even cleaner: give slot 4 value v with freq=1, AND slot 5, 6, 7 = known values, OR check when
    # the decoded output changes as v sweeps 0..16383!
    # Remember: if freq=1 at v, the decoder computes x' = freq_true * (x>>14) + v - cum_true!
    # Because Apple's decoder does NOT reject st[4]>>32 != 1, st[4] low 32 bits will equal:
    #   (freq_true * ((1<<32 + tail4)>>14) + v - cum_true) & 0xffffffff !!
    # WAIT A SECOND! Look at that formula:
    #   For a FIXED v with x = (1<<46) + v (so x>>14 == 1<<32, Wait: (1<<32) has low32 = 0):
    #   If x = (1<<32) + v, then x>>14 = 1<<18!
    #   Then x' = (freq_true << 18) + (v - cum_true)!!
    #   OH!! MY!! GOD!!
    #   IF WE SET st[4] = (1<<32) + v, THEN AFTER DECODING THE COMMAND SYMBOL,
    #   st[4] LOW 32 BITS LITERALLY RETURNS `(freq_true << 18) + (v - cum_true)` DIRECTLY IN `tail[16..19]`!!
    print("\n--- Direct readout of initial command CDF (state 0 = lit_state_count) via st[4] tail! ---")
    # Let's verify this trick!
    # Set st[4] = (1<<32) + v directly (Wait: we can just use add_sym(v, 1) with tail_u32[4] = 0?
    # With add_sym(v, 1): x = (1<<32)*16384 + v -> x>>14 = 1<<32 -> freq*(x>>14) overflows 32 bits,
    # so low32 of x' is JUST `(v - cum_true)`!
    # Even better: if tail_u32[4] = 1, then x = ((1<<32)+1)*16384 + v -> x>>14 = (1<<32)+1 ->
    # low32 of x' = `(freq_true + v - cum_true) & 0xffffffff`!!
    # Wait: if we read low32 of x' at tail_u32[4]=0 -> gives `(v - cum_true)` -> IMMEDIATELY GIVES `cum_true`!
    # And at tail_u32[4]=1 -> gives `(freq_true + v - cum_true)` -> difference IMMEDIATELY GIVES `freq_true`!!
    # Wait: we just need the block to decode successfully (any valid continuation after cmd)!
    # For cmd 12..15 (rep0..3 long): needs 1..2 len symbols; for cmd 8..11 (rep short): needs 1 sym;
    # for cmd 7 (short rep len 1): needs 0 syms; for cmd 0..6 (fresh match): needs len + dist syms.
    # Let's test `v = 15360` first with tail4=0 and tail4=1!
    for t4 in [0, 1]:
        tail = bytearray(32)
        struct.pack_into("<I", tail, 4 * 4, t4)
        enc = RansEncoder(bytes(tail))
        encode_block_size(enc, 64, 1)
        enc.add_bypass(0x41, 8)
        enc.add_sym(0, 8192)
        enc.add_sym(15360, 1)         # probe v=15360!
        enc.add_sym(10 * 1024, 1024)
        enc.add_sym(3 * 1024, 1024)
        d = oracle.decode(wrap_stream([(0, enc.finish())]), 256)
        out_t4, = struct.unpack_from("<I", d, 32 + 16)
        print(f"  v=15360, t4={t4}: out_t4={out_t4} (0x{out_t4:08x})")


if __name__ == "__main__":
    main()
