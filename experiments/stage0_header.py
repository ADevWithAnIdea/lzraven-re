#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 0: Probe LZRAVEN stream header (0xECCA002B), scratch sizes, and quantized dictionary size."""

import json
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from oracle import oracle

EXPECTED_MAGIC = 0xECCA002B


def quantized_size(idx: int) -> int:
    return (4 + (idx & 3)) << (14 + (idx >> 2))


def expected_idx(src_len: int) -> int:
    for i in range(64):
        if quantized_size(i) >= src_len:
            return i
    return 63


def main():
    enc_scratch = oracle.encode_scratch_size()
    dec_scratch = oracle.decode_scratch_size()
    print(f"encode_scratch_size = {enc_scratch} (0x{enc_scratch:x})")
    print(f"decode_scratch_size = {dec_scratch} (0x{dec_scratch:x})")

    sizes = [
        0, 1, 2, 16, 63, 64, 65, 1024, 32768,
        65535, 65536, 65537,
        81920, 81921,
        98304, 98305,
        114688, 114689,
        131072, 131073,
        262144, 524288, 524289,
        1048576, 4194304, 8388608, 8388609, 16777216,
    ]
    rows = []
    for sz in sizes:
        data = b"\x00" * sz
        comp = oracle.encode(data)
        if len(comp) == 0:
            rows.append({"src_len": sz, "comp_len": 0, "note": "empty output"})
            print(f"src_len={sz:>10}: comp_len=0 (empty)")
            continue
        magic, params = struct.unpack_from("<II", comp, 0)
        low26 = params & 0x03FF_FFFF
        idx = params >> 26
        qsz = quantized_size(idx)
        exp_i = expected_idx(sz)
        ok_magic = (magic == EXPECTED_MAGIC)
        ok_low = (low26 == 0)
        ok_idx = (idx == exp_i)
        rows.append({
            "src_len": sz,
            "comp_len": len(comp),
            "magic": f"0x{magic:08x}",
            "params": f"0x{params:08x}",
            "idx": idx,
            "quantized_size": qsz,
            "expected_idx": exp_i,
            "match_formula": ok_idx,
        })
        print(
            f"src_len={sz:>10}: comp_len={len(comp):>6} magic=0x{magic:08x} "
            f"params=0x{params:08x} idx={idx:>2} qsz={qsz:>10} exp_idx={exp_i:>2} "
            f"ok={ok_magic and ok_low and ok_idx}"
        )

    # Probe decoder validation of header fields
    sample = oracle.encode(b"A" * 100)
    assert oracle.decode(sample, 100) == b"A" * 100
    dec_tests = {}
    # Bad magic
    bad_magic = struct.pack("<I", 0xECCA002C) + sample[4:]
    dec_tests["bad_magic_rejected"] = (len(oracle.decode(bad_magic, 100)) == 0)
    # Non-zero low bits in params
    low_bit_rejects = []
    for bit in range(26):
        mut = sample[:4] + struct.pack("<I", struct.unpack_from("<I", sample, 4)[0] | (1 << bit)) + sample[8:]
        low_bit_rejects.append(len(oracle.decode(mut, 100)) == 0)
    dec_tests["all_26_low_param_bits_rejected"] = all(low_bit_rejects)
    # High 6 bits in params (0..63)
    high_bit_accepts = []
    for idx in range(64):
        mut = sample[:4] + struct.pack("<I", idx << 26) + sample[8:]
        high_bit_accepts.append(oracle.decode(mut, 100) == b"A" * 100)
    dec_tests["all_64_dict_indices_accepted"] = all(high_bit_accepts)

    print("Decoder header validation:", json.dumps(dec_tests, indent=2))
    out_path = pathlib.Path(__file__).resolve().parent.parent / "results" / "stage0_header.json"
    out_path.write_text(json.dumps({
        "encode_scratch_size": enc_scratch,
        "decode_scratch_size": dec_scratch,
        "size_sweep": rows,
        "decoder_validation": dec_tests,
    }, indent=2))


if __name__ == "__main__":
    main()
