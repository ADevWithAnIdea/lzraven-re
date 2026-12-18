#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 2c: Extract block-len delta rule, binary/16-ary CDF init, and exact adaptation rules."""

import json
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle
from oracle.rans_craft import RansEncoder, wrap_stream
from experiments.stage2a_rans_init_verify import RansReader


def encode_block_len_delta(enc: RansEncoder, delta: int):
    if delta == 0:
        enc.add_bypass(0, 5)
    elif delta > 0:
        v = (delta << 1) | 1
        nbits = v.bit_length() - 1
        enc.add_bypass(nbits, 5)
        enc.add_bypass(v & ((1 << nbits) - 1), nbits)
    else:
        v = ((-delta) << 1) | 0
        nbits = v.bit_length() - 1
        enc.add_bypass(nbits, 5)
        enc.add_bypass(v & ((1 << nbits) - 1), nbits)


def probe_block_len_delta():
    print("=== 1. Multi-block length delta encoding (3 blocks: 512K, 512K, 64B) ===")
    data = b"A" * (1024 * 1024 + 64)
    c = oracle.encode(data)
    off = 8
    bi = 0
    while off + 4 <= len(c):
        bh, = struct.unpack_from("<I", c, off)
        off += 4
        if bh == 0:
            break
        ps = bh >> 12
        fl = bh & 0xFFF
        bpl = c[off:off + ps]
        off += ps
        words = struct.unpack_from(f"<{ps // 4}I", bpl, 0)
        r = RansReader(words)
        r.init_states()
        b0 = r.bypass(5)
        b1 = r.bypass(b0) if b0 > 0 else 0
        print(f"  block {bi}: ps={ps} flags=0x{fl:03x} b0={b0} b1=0x{b1:x}")
        bi += 1

    # Also test block 1 with delta = 0 (64B then 64B) using crafted stream!
    # Wait: in block 1, is there a first-byte bypass or does it immediately decode is_match?
    enc0 = RansEncoder(b"\x00" * 32)
    encode_block_len_delta(enc0, 64)
    enc0.add_bypass(0x41, 8)       # first byte 'A'
    enc0.add_sym(0, 8192)          # is_match=1 (slot 3)
    enc0.add_sym(15360, 256)       # cmd 12 rep0_long (slot 4)
    enc0.add_sym(10 * 1024, 1024)  # s1=10 (slot 5)
    enc0.add_sym(3 * 1024, 1024)   # esc10=3 -> len=31 (slot 6)
    pl0 = enc0.finish()

    # For block 1 of length 64 (delta=0):
    # Does block 1 start at pos=64 with NO raw first byte bypass?
    # Note: if delta=0 uses b0=0 (5 bits on slot 0) and b1=0 (0 bits -> does slot 1 advance or not?!)
    for skip_slot1 in [False, True]:
        enc1 = RansEncoder(b"\x00" * 32)
        enc1.add_bypass(0, 5)  # slot 0: b0=0
        if not skip_slot1:
            enc1.slot = (enc1.slot + 1) & 7  # if b0=0 still consumes slot 1
        # Now decode is_match=1, cmd=12 (rep0_long), len=32 (s1=10, esc10=4)!
        # Note: after block 0, we don't know adapted CDFs yet, so use freq=1 and test!
        # Wait: use cum=0 for is_match=1, cum=15360 for cmd 12, etc.
        enc1.add_sym(0, 1)
        enc1.add_sym(15400, 1)
        enc1.add_sym(10 * 1024 + 500, 1)
        enc1.add_sym(4 * 1024 + 500, 1)
        pl1 = enc1.finish()
        dec = oracle.decode(wrap_stream([(0, pl0), (0, pl1)]), 512)
        print(f"  crafted 2-block (delta=0, skip_slot1={skip_slot1}): dec_len={len(dec)} blk1_head={dec[64:72]!r}")


def probe_initial_command_cdf_lit():
    print("\n=== 2. Extracting initial command CDF (literal state, lit_state_count) ===")
    # We have 64B block: first byte 'A' (slot 2), is_match=1 (slot 3), cmd=v (slot 4).
    # Problem: depending on which command c in 0..15 is decoded at slot 4, different numbers
    # of symbols follow before pos reaches 32!
    # Wait: if we make block len = 64 (coded_end = 32), and we want ANY command c in 0..15
    # to decode cleanly so we can read out (cum, freq) from st[4] low32:
    # We can just encode a valid continuation, OR even simpler:
    # For EVERY v in range(0, 16384, 256):
    # Wait: SPEC.md says lit_state_count is u8[16] scaled x256! So every boundary is a multiple of 256!
    # Let's verify by checking EVERY v in 0..16383 using a 2-step approach:
    # Step A: find boundaries where behavior changes, Step B: read exact (cum, freq) via t4=0/1!
    # Wait: what is the easiest valid continuation for EACH command type?
    #   cmd 7 (short rep, len=1): writes 1 byte ('A'), pos becomes 2 -> need 30 more bytes!
    #   cmd 8..11 (rep short, len=2..17): reads 1 sym (s), writes 2+s bytes. If s=15 -> 17 bytes -> pos=18.
    #   cmd 12..15 (rep long, len=18..348): reads s1=10, esc10=3 -> writes 31 bytes -> pos=32 DONE!
    #   cmd 0..6 (fresh match): reads len ladder (s1=10, esc10=3 -> len=31), then d1, d2, bypass -> pos=32 DONE!
    # WAIT A SECOND!
    # If we put 100 bytes of prefix BEFORE our probe command (or just build a helper that tries
    # the few possible continuation templates, or even better: block len = 64, first 4 bytes are
    # 4 literals, or just test fresh-match + rep-long + rep-short + short-rep templates!),
    # wait: for cmd 0..6 (fresh match), dist must be <= pos!
    # At pos=1, ONLY dist=1 (cmd 0!) is valid! For cmd 1..6, distance > 1, so we need pos >= max_dist_of_class!
    # Wait: at block 0, rep0=1, rep1=?, rep2=?, rep3=? Let's check what rep0..3 are initialized to!
    # Let's first test cmd 12..15 (v near 15360..16383) at pos=1, AND at pos=300 (via a 300B raw block 0!)
    # WHOA!! GENIUS!!
    # IF BLOCK 0 IS A *RAW/STORED* BLOCK OF 512 KiB (or 65536 bytes), THEN AT THE START OF BLOCK 1,
    # `pos = 512 KiB`, SO *EVERY* DISTANCE CLASS 0..4 IS <= pos AND *ALL* 16 COMMANDS ARE VALID,
    # WHILE THE MODEL IS STILL 100% UNTOUCHED (FRESH INITIAL STATE)!!
    # Let's verify whether a raw block leaves the model untouched and advances `pos`!
    raw_blk0 = bytes(i & 0xFF for i in range(65536))
    # Wait: if block 0 is raw (flags=1), does prev_block_len update to 65536 or stay 0? Let's test!
    for prev_len_guess in [0, 65536]:
        enc = RansEncoder(b"\x00" * 32)
        encode_block_len_delta(enc, 64 - prev_len_guess)
        # Wait: if raw_blk0 already wrote 65536 bytes, is there a first-byte bypass in block 1?
        for has_first_lit in [False, True]:
            enc = RansEncoder(b"\x00" * 32)
            encode_block_len_delta(enc, 64 - prev_len_guess)
            if has_first_lit:
                enc.add_bypass(0x41, 8)
            enc.add_sym(0, 8192)
            enc.add_sym(15360, 256)
            enc.add_sym(10 * 1024, 1024)
            enc.add_sym((3 if has_first_lit else 4) * 1024, 1024)
            dec = oracle.decode(wrap_stream([(1, raw_blk0), (0, enc.finish())]), 70000)
            print(f"  raw(65536)+coded(64) prev={prev_len_guess} first_lit={has_first_lit}: dec_len={len(dec)} tail64={dec[65536:65544]!r}")


if __name__ == "__main__":
    probe_block_len_delta()
    probe_initial_command_cdf_lit()
