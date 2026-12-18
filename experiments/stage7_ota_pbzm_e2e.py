#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 7: End-to-end real-world macOS 27.3 pbzm OTA verification using liblzraven-rs.

1. Uses HTTP Range requests against Apple's public macOS 27.3 OTA ZIP.
2. Downloads `payload.000` (~1.1 MB pbzm container), lists and decompresses every chunk with
   BOTH our clean-room Rust `liblzraven-rs` (CLI + C FFI) AND macOS's public `<compression.h>`
   oracle (`0xD05`), verifying 100% byte-for-byte parity.
3. Uses our Rust `lzraven_decode_prefix` (downloading only leading block(s) per chunk!) to
   binary-search the `pbzm` payload buckets for `System/Library/Audio/Tunings/AID48/`.
4. Decompresses the matching `pbzm` chunk(s) with `liblzraven-rs`, verifies 100% parity against
   macOS's oracle, extracts `AID48` into a temporary directory, compiles via `beatdrop.py`,
   and verifies the exact expected SHA-256 hashes of `AID48.json`, `AID48_spk0.json`, and
   `AID48_spk3.json`.
"""

import ctypes
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, "/Users/user/scripts")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from gravity_firmware import beatdrop
from oracle import oracle

OTA_URL = (
    "https://updates.cdn-apple.com/2026FallFCS/"
    "4f6f8d37-5331-4804-ac1c-7d5c26c2a8b4/"
    "com_apple_MobileAsset_MacSoftwareUpdate/"
    "0c9d0b6968cd148c7b2ce8bf7e554e47e09d4d38.zip"
)

EXPECTED_AID48_HASHES = {
    "AID48.json": "5e85271a942dca1b3dda60d7b200de8fe8b802a760b145c01fa8ca9aadf69ec4",
    "AID48_spk0.json": "8b6e1c6eb959729c275c01aa9ba4645bd5d0e8f39ca91415d3cb44bb29dc0dbe",
    "AID48_spk3.json": "9482d830bbeeb5b8456e3621a183b0c4a64125f9d903c9fb76fb3f7d7b06adde",
}

RUST_TARGET = pathlib.Path("/Users/user/liblzraven-rs/target/release")
LZRAVEN_CLI = RUST_TARGET / "lzraven"
LZRAVEN_DYLIB = RUST_TARGET / "liblzraven.dylib"

_rust_lib = ctypes.CDLL(str(LZRAVEN_DYLIB))
_rust_lib.lzraven_decode.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
_rust_lib.lzraven_decode.restype = ctypes.c_size_t
_rust_lib.lzraven_decode_prefix.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
_rust_lib.lzraven_decode_prefix.restype = ctypes.c_size_t
_rust_lib.lzraven_decode_pbzm_chunk.argtypes = [
    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t
]
_rust_lib.lzraven_decode_pbzm_chunk.restype = ctypes.c_size_t


def rust_decode_pbzm_chunk(raw: bytes, expected_unc: int) -> bytes:
    dst = ctypes.create_string_buffer(max(expected_unc, 1))
    src = ctypes.create_string_buffer(raw, len(raw))
    n = _rust_lib.lzraven_decode_pbzm_chunk(dst, expected_unc, src, len(raw), expected_unc)
    if n != expected_unc:
        raise RuntimeError(f"rust_decode_pbzm_chunk failed: got {n}, expected {expected_unc}")
    return dst.raw[:n]


def rust_decode_prefix(raw: bytes, max_out: int = 262144) -> bytes:
    if raw[:4] != b"\x2b\x00\xca\xec":
        return raw[:max_out]
    dst = ctypes.create_string_buffer(max_out)
    src = ctypes.create_string_buffer(raw, len(raw))
    n = _rust_lib.lzraven_decode_prefix(dst, max_out, src, len(raw))
    if n == 0:
        return b""
    return dst.raw[:n]


def pbzm_chunks_for_payload(client, lhoff, comp):
    lh = client.get(lhoff, lhoff + 256)
    ln, le = struct.unpack_from("<HH", lh, 26)
    base = lhoff + 30 + ln + le
    end = base + comp
    magic = client.get(base, base + 11)
    if magic[:4] != b"pbzm":
        return magic[:4], []
    chunks = []
    off = base + 12
    while off + 16 <= end:
        unc_len, comp_len = struct.unpack(">QQ", client.get(off, off + 15))
        chunks.append((off + 16, unc_len, comp_len))
        off += 16 + comp_len
    return b"pbzm", chunks


def probe_pbzm_chunk_first_path(client, c_off, c_len):
    # Read stream header + first block header (12 bytes) to see exact size of block 0!
    hdr = client.get(c_off, c_off + min(c_len, 16) - 1)
    if hdr[:4] == b"\x2b\x00\xca\xec" and len(hdr) >= 12:
        bhdr, = struct.unpack_from("<I", hdr, 8)
        blk0_psize = bhdr >> 12
        need = min(c_len, 12 + blk0_psize)
        # Fetch exact block 0 (plus small headroom if cheap; if block 0 is huge >512K raw, cap at 512K+12)
        raw = client.get(c_off, c_off + need - 1)
        dec = rust_decode_prefix(raw, 262144)
    else:
        raw = client.get(c_off, c_off + min(c_len, 65536) - 1)
        dec = raw
    return beatdrop._first_yaa_path(dec)


def main():
    report = {
        "ota_url": OTA_URL,
        "payload_000": {},
        "aid48_extraction": {},
    }

    with beatdrop._RangeClient(OTA_URL, timeout=60) as client:
        payloads, links_entry = beatdrop._list_ota_entries(client)
        print(f"Found {len(payloads)} payloadv2 entries in macOS 27.3 OTA ZIP")

        # ------------------------------------------------------------------
        # Part 1: Download & verify payload.000 (1.1 MB pbzm container)
        # ------------------------------------------------------------------
        p0 = [p for p in payloads if p[0] == 0]
        assert p0, "payload.000 not found!"
        idx0, comp0, lhoff0 = p0[0]
        lh0 = client.get(lhoff0, lhoff0 + 256)
        ln0, le0 = struct.unpack_from("<HH", lh0, 26)
        base0 = lhoff0 + 30 + ln0 + le0
        print(f"\n=== Part 1: Downloading payload.000 ({comp0:,} bytes) ===")
        p0_bytes = client.get(base0, base0 + comp0 - 1)
        assert p0_bytes[:4] == b"pbzm", f"Unexpected payload.000 magic: {p0_bytes[:4]!r}"

        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            p0_file = tdp / "payload.000"
            p0_out = tdp / "payload.000.raw"
            p0_file.write_bytes(p0_bytes)

            # Inspect with Rust CLI `pbzm-list`
            list_out = subprocess.check_output([str(LZRAVEN_CLI), "pbzm-list", "-i", str(p0_file)], text=True)
            print(list_out.strip())

            # Decompress entire pbzm container with Rust CLI `pbzm-decode`
            subprocess.run(
                [str(LZRAVEN_CLI), "pbzm-decode", "-i", str(p0_file), "-o", str(p0_out)],
                check=True,
            )
            rust_p0_plain = p0_out.read_bytes()

            # Verify EVERY chunk in payload.000 against Apple's public libcompression oracle!
            off = 12
            apple_p0_plain = bytearray()
            chunk_stats = []
            while off < len(p0_bytes):
                unc, clen = struct.unpack_from(">QQ", p0_bytes, off)
                off += 16
                cdata = p0_bytes[off:off + clen]
                off += clen
                if clen == unc:
                    a_dec = cdata
                    r_dec = rust_decode_pbzm_chunk(cdata, unc)
                    codec = "raw"
                else:
                    a_dec = oracle.decode(cdata, unc + 64)
                    r_dec = rust_decode_pbzm_chunk(cdata, unc)
                    codec = "lzraven"
                assert a_dec == r_dec, f"payload.000 chunk {len(chunk_stats)} parity MISMATCH!"
                apple_p0_plain.extend(a_dec)
                chunk_stats.append({"index": len(chunk_stats), "unc": unc, "comp": clen, "codec": codec})

            assert bytes(apple_p0_plain) == rust_p0_plain
            p0_sha = hashlib.sha256(rust_p0_plain).hexdigest()
            print(
                f"  [PASS] payload.000: {len(chunk_stats)} chunks, "
                f"{comp0:,} B -> {len(rust_p0_plain):,} B, "
                f"100% byte-for-byte parity with macOS libcompression! sha256={p0_sha[:16]}..."
            )
            report["payload_000"] = {
                "compressed_bytes": comp0,
                "decompressed_bytes": len(rust_p0_plain),
                "chunks": chunk_stats,
                "decompressed_sha256": p0_sha,
                "apple_oracle_byte_exact_parity": True,
            }

        # ------------------------------------------------------------------
        # Part 2: Locate & extract System/Library/Audio/Tunings/AID48/ via HTTP Range + liblzraven-rs!
        # ------------------------------------------------------------------
        print("\n=== Part 2: Locating & decompressing System/Library/Audio/Tunings/AID48/ via HTTP Range ===")
        aid = "AID48"
        prefix = f"System/Library/Audio/Tunings/{aid}/"
        wanted_suffixes = (
            "DSP/Graphs/builtin_speaker_out.dspg",
            "DSP/Strips/builtin_speaker_out_general.austrip",
            "DSP/Strips/builtin_speaker_out_general_0.austrip",
            "DSP/Strips/builtin_speaker_out_general_1.austrip",
            "DSP/Strips/builtin_speaker_out_general_2.austrip",
            "DSP/Strips/builtin_speaker_out_general_3.austrip",
            "DSP/Strips/builtin_speaker_out_general_4.austrip",
            "DSP/Strips/builtin_speaker_out_general.propstrip",
            "-appl.plist",
        )
        hardlink_map = beatdrop._read_ota_links_for_aid(client, links_entry, prefix, wanted_suffixes)
        small_buckets = [p for p in reversed(payloads) if p[1] <= 180_000_000][:10]
        candidate_buckets = small_buckets + [p for p in reversed(payloads) if p not in small_buckets]
        tunings_prefix = "System/Library/Audio/Tunings/"
        tunings_end = tunings_prefix + "\xff"

        extracted = {}
        chunks_verified = []
        scanned = 0
        for idx, comp, lhoff in candidate_buckets:
            magic, chunks = pbzm_chunks_for_payload(client, lhoff, comp)
            if magic != b"pbzm" or not chunks:
                scanned += 1
                continue
            lo, hi = 0, len(chunks) - 1
            while lo < hi:
                mid = (lo + hi + 1) // 2
                fp = probe_pbzm_chunk_first_path(client, chunks[mid][0], chunks[mid][2])
                if fp and fp <= tunings_prefix:
                    lo = mid
                else:
                    hi = mid - 1
            fp_lo = probe_pbzm_chunk_first_path(client, chunks[lo][0], chunks[lo][2])
            if fp_lo and fp_lo > tunings_end:
                scanned += 1
                if scanned >= len(small_buckets) and beatdrop._required_tuning_files_complete(
                    extracted, aid, required_speaker_ids=(0, 3)
                ):
                    break
                continue

            stream = bytearray()
            for cidx in range(lo, min(len(chunks), lo + 16)):
                if cidx > lo:
                    nfp = probe_pbzm_chunk_first_path(client, chunks[cidx][0], chunks[cidx][2])
                    if nfp and nfp > tunings_end:
                        break
                c_off, c_unc, c_len = chunks[cidx]
                raw_chunk = client.get(c_off, c_off + c_len - 1)
                rust_dec = rust_decode_pbzm_chunk(raw_chunk, c_unc)
                # Also cross-check EVERY downloaded OTA chunk against macOS libcompression!
                apple_dec = raw_chunk if c_len == c_unc else oracle.decode(raw_chunk, c_unc + 64)
                assert rust_dec == apple_dec, f"OTA payload.{idx:03d} chunk {cidx} parity MISMATCH!"
                chunks_verified.append({
                    "payload": f"payload.{idx:03d}",
                    "chunk_index": cidx,
                    "comp_bytes": c_len,
                    "unc_bytes": c_unc,
                    "apple_oracle_parity": True,
                })
                stream.extend(rust_dec)
                if cidx == lo and b"Audio/Tunings/" not in rust_dec:
                    if cidx + 1 < len(chunks):
                        nfp = probe_pbzm_chunk_first_path(client, chunks[cidx + 1][0], chunks[cidx + 1][2])
                        if nfp and nfp > tunings_end:
                            break

            found = beatdrop._extract_yaa_files(bytes(stream), prefix, wanted_suffixes, hardlink_map=hardlink_map)
            if found:
                print(f"  Extracted {len(found)} AID48 files from payload.{idx:03d} (starting at chunk {lo}): {sorted(found.keys())}")
                extracted.update(found)
            scanned += 1
            if scanned >= len(small_buckets) and beatdrop._required_tuning_files_complete(
                extracted, aid, required_speaker_ids=(0, 3)
            ):
                break

        assert beatdrop._required_tuning_files_complete(extracted, aid, required_speaker_ids=(0, 3)), (
            f"Incomplete AID48 files: {sorted(extracted.keys())}"
        )

        # Compile AID48 with beatdrop.py inside a TemporaryDirectory (do NOT persist Apple tuning blobs!)
        with tempfile.TemporaryDirectory() as td:
            aid_dir = pathlib.Path(td) / aid
            for rel, data in sorted(extracted.items()):
                p = aid_dir / pathlib.Path(*pathlib.PurePosixPath(rel).parts)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)

            compiled = beatdrop.compile_aid_dir(aid_dir, 48)
            verified = beatdrop._verify_compiled_configs(48, compiled)

            print("\n=== Part 3: AID48 Compiled Config SHA-256 Verification ===")
            hashes_out = {}
            for fname, exp_sha in sorted(EXPECTED_AID48_HASHES.items()):
                assert fname in verified, f"Missing {fname}"
                got_sha = hashlib.sha256(verified[fname]).hexdigest()
                ok = (got_sha == exp_sha)
                print(f"  [{'PASS' if ok else 'FAIL'}] {fname:16s} sha256={got_sha}")
                assert ok, f"SHA-256 mismatch for {fname}: got {got_sha}, expected {exp_sha}"
                hashes_out[fname] = {"sha256": got_sha, "expected": exp_sha, "match": ok}

            report["aid48_extraction"] = {
                "chunks_decompressed_and_verified": chunks_verified,
                "extracted_file_count": len(extracted),
                "compiled_hashes": hashes_out,
            }

    out_path = pathlib.Path(__file__).resolve().parent.parent / "results" / "stage7_ota_pbzm_e2e.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(f"\nALL REAL-WORLD macOS 27.3 pbzm OTA & AID48 SHA-256 CHECKS PASSED! Report saved to {out_path}")


if __name__ == "__main__":
    main()
