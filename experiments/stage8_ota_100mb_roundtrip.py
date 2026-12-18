#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 8: Broad ~120+ MiB real-world macOS 27.3 pbzm OTA bidirectional verification.

Samples diverse `pbzm` chunks across multiple payload buckets of Apple's public
macOS 27.3 OTA ZIP via HTTP Range requests (targeting >= 120 MiB total uncompressed
plaintext across small-file, framework/plist, and Mach-O/code buckets):

1. Inspects every Apple-emitted block header & BCJ/raw flag (`0x000`, `0x001`,
   `0x002`, `0x402`, `0x802`, `0xC02`, `0x004`, `0x006`, ...).
2. Decodes every sampled OTA chunk with BOTH `liblzraven-rs` AND macOS's public
   `<compression.h>` oracle (`0xD05`), asserting 100% byte-for-byte parity.
3. Re-encodes every sampled chunk with `liblzraven-rs` (`lzraven_encode`) and
   decodes the Rust-produced stream with BOTH macOS's `<compression.h>` oracle
   AND `liblzraven-rs`, asserting 100% byte-for-byte parity.
4. Re-encodes representative chunks into fresh `pbzm` containers via the Rust CLI
   (`lzraven pbzm-encode`) and verifies every chunk decodes cleanly with macOS's
   `<compression.h>` oracle AND `lzraven pbzm-decode`.

No proprietary Apple payload data is stored on disk; only aggregate metrics,
flags, compression ratios, and SHA-256 digests are written to
`results/stage8_ota_100mb_roundtrip.json`.
"""

import ctypes
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import time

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

RUST_TARGET = pathlib.Path("/Users/user/liblzraven-rs/target/release")
LZRAVEN_CLI = RUST_TARGET / "lzraven"
LZRAVEN_DYLIB = RUST_TARGET / "liblzraven.dylib"

_rust_lib = ctypes.CDLL(str(LZRAVEN_DYLIB))
_rust_lib.lzraven_decode.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_rust_lib.lzraven_decode.restype = ctypes.c_size_t
_rust_lib.lzraven_decode_pbzm_chunk.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_size_t,
]
_rust_lib.lzraven_decode_pbzm_chunk.restype = ctypes.c_size_t
_rust_lib.lzraven_encode.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_rust_lib.lzraven_encode.restype = ctypes.c_size_t


def rust_decode_pbzm_chunk(raw: bytes, expected_unc: int) -> bytes:
    dst = ctypes.create_string_buffer(max(expected_unc, 1))
    src = ctypes.create_string_buffer(raw, len(raw))
    n = _rust_lib.lzraven_decode_pbzm_chunk(dst, expected_unc, src, len(raw), expected_unc)
    if n != expected_unc:
        raise RuntimeError(f"rust_decode_pbzm_chunk failed: got {n}, expected {expected_unc}")
    return dst.raw[:n]


def rust_decode(comp: bytes, expected_unc: int) -> bytes:
    dst = ctypes.create_string_buffer(max(expected_unc, 1))
    src = ctypes.create_string_buffer(comp, len(comp))
    n = _rust_lib.lzraven_decode(dst, expected_unc, src, len(comp))
    if n != expected_unc:
        raise RuntimeError(f"rust_decode failed: got {n}, expected {expected_unc}")
    return dst.raw[:n]


def rust_encode(plain: bytes) -> bytes:
    cap = len(plain) + (len(plain) // 524288 + 4) * 16 + 4096
    dst = ctypes.create_string_buffer(cap)
    src = ctypes.create_string_buffer(plain, len(plain))
    n = _rust_lib.lzraven_encode(dst, cap, src, len(plain))
    if n == 0:
        raise RuntimeError(f"rust_encode failed for len={len(plain)}")
    return dst.raw[:n]


def inspect_blocks(stream: bytes):
    """Parse LZRAVEN stream header and block headers without decoding."""
    if len(stream) < 12 or stream[:4] != b"\x2b\x00\xca\xec":
        return {"is_lzraven": False, "blocks": 0, "flags": []}
    params, = struct.unpack_from("<I", stream, 4)
    dict_idx = (params >> 26) & 0x3F
    off = 8
    flags = []
    while off + 4 <= len(stream):
        hdr, = struct.unpack_from("<I", stream, off)
        off += 4
        if hdr == 0:
            break
        psize = hdr >> 12
        flg = hdr & 0xFFF
        flags.append(f"0x{flg:03x}")
        off += psize
    return {
        "is_lzraven": True,
        "dict_idx": dict_idx,
        "blocks": len(flags),
        "unique_flags": sorted(set(flags)),
        "all_flags_count": len(flags),
    }


def list_pbzm_chunks_remote(client, lhoff, comp, max_chunks=24):
    lh = client.get(lhoff, lhoff + 256)
    ln, le = struct.unpack_from("<HH", lh, 26)
    base = lhoff + 30 + ln + le
    end = base + comp
    magic = client.get(base, base + 11)
    if magic[:4] != b"pbzm":
        return magic[:4], []
    chunks = []
    off = base + 12
    while off + 16 <= end and len(chunks) < max_chunks:
        unc_len, comp_len = struct.unpack(">QQ", client.get(off, off + 15))
        chunks.append((off + 16, unc_len, comp_len))
        off += 16 + comp_len
    return b"pbzm", chunks


def main():
    report = {
        "ota_url": OTA_URL,
        "chunks_tested": [],
        "pbzm_reencode_tests": [],
        "totals": {},
    }

    with beatdrop._RangeClient(OTA_URL, timeout=60) as client:
        payloads, _ = beatdrop._list_ota_entries(client)
        by_idx = {idx: (comp, lhoff) for idx, comp, lhoff in payloads}
        print(f"Found {len(payloads)} payloadv2 buckets in macOS 27.3 OTA ZIP")

        # Select diverse payload buckets spanning the entire OTA archive:
        # - 0: small-file bucket (plist/metadata/configs)
        # - 1, 5, 10, 20, 35, 50, 75, 100, 130, 170, 220, 280, 340, 400 (or evenly spaced indices)
        sorted_indices = sorted(by_idx.keys())
        max_idx = sorted_indices[-1]
        candidate_buckets = [0]
        # Pick 14 evenly spaced buckets across the rest of the OTA archive
        for k in range(1, 15):
            pos = int(k * (len(sorted_indices) - 1) / 14)
            b = sorted_indices[pos]
            if b not in candidate_buckets:
                candidate_buckets.append(b)

        print(f"Sampling buckets (max idx={max_idx}): {candidate_buckets}")

        selected = []  # (bucket_idx, chunk_idx, c_off, unc, clen)
        total_planned_unc = 0
        for b in candidate_buckets:
            comp, lhoff = by_idx[b]
            magic, chunks = list_pbzm_chunks_remote(client, lhoff, comp, max_chunks=8)
            if magic != b"pbzm" or not chunks:
                print(f"  payload.{b:03d}: skipped (magic={magic!r})")
                continue
            # Pick 2 chunks from key buckets (small-file, code/BCJ, mixed) to reach >= 128 MiB plaintext
            if b == 0 and len(chunks) >= 4:
                pick_indices = [0, 2]
            elif b == 24 and len(chunks) >= 4:
                pick_indices = [2, 3]
            elif b in (4, 12, 21, 25) and len(chunks) >= 4:
                pick_indices = [1, 3]
            else:
                pick_indices = [min(2, len(chunks) - 1)]
            for ci in pick_indices:
                c_off, unc, clen = chunks[ci]
                if unc > 20 * 1024 * 1024:
                    continue
                selected.append((b, ci, c_off, unc, clen))
                total_planned_unc += unc
            if total_planned_unc >= 160 * 1024 * 1024 and len(selected) >= 16:
                break

        print(
            f"\nSelected {len(selected)} pbzm chunks across "
            f"{len(set(x[0] for x in selected))} payload buckets "
            f"({total_planned_unc / (1024 * 1024):.2f} MiB total plaintext)\n"
        )

        tot_unc = 0
        tot_apple_comp = 0
        tot_apple_reenc = 0
        tot_rust_comp = 0
        tot_apple_blocks = 0
        tot_rust_blocks = 0
        tot_rust_dec_s = 0.0
        tot_apple_dec_s = 0.0
        tot_rust_enc_s = 0.0
        tot_apple_enc_s = 0.0
        all_apple_flags = set()
        all_rust_flags = set()
        pbzm_tested = 0

        for idx, (b, ci, c_off, unc, clen) in enumerate(selected):
            raw_chunk = client.get(c_off, c_off + clen - 1)
            assert len(raw_chunk) == clen

            apple_meta = inspect_blocks(raw_chunk)

            # 1. Decode OTA chunk with BOTH liblzraven-rs and macOS oracle
            t0 = time.perf_counter()
            rust_dec = rust_decode_pbzm_chunk(raw_chunk, unc)
            t_rust_dec = time.perf_counter() - t0

            t0 = time.perf_counter()
            if apple_meta["is_lzraven"]:
                apple_dec = oracle.decode(raw_chunk, unc + 64)
            else:
                apple_dec = raw_chunk
            t_apple_dec = time.perf_counter() - t0

            assert len(rust_dec) == unc, f"payload.{b:03d}[{ci}] rust len {len(rust_dec)} != {unc}"
            assert rust_dec == apple_dec, f"payload.{b:03d}[{ci}] Apple->Rust parity mismatch!"

            sha256 = hashlib.sha256(rust_dec).hexdigest()

            # 2. Re-encode with liblzraven-rs -> decode with macOS oracle & Rust!
            #    Also time Apple's local oracle.encode on the exact same plaintext for throughput parity.
            t0 = time.perf_counter()
            apple_reenc = oracle.encode(rust_dec)
            t_apple_enc = time.perf_counter() - t0

            t0 = time.perf_counter()
            rust_comp = rust_encode(rust_dec)
            t_rust_enc = time.perf_counter() - t0

            rust_meta = inspect_blocks(rust_comp)
            apple_from_rust = oracle.decode(rust_comp, unc + 64)
            assert apple_from_rust == rust_dec, f"payload.{b:03d}[{ci}] Rust->Apple parity mismatch!"
            rust_from_rust = rust_decode(rust_comp, unc)
            assert rust_from_rust == rust_dec, f"payload.{b:03d}[{ci}] Rust->Rust parity mismatch!"

            # 3. Also test full pbzm container encode -> Apple oracle chunk decode + Rust pbzm-decode
            #    on 4 diverse chunks (small-file + 3 BCJ/data chunks)
            did_pbzm = False
            if pbzm_tested < 4 and (
                idx == 0
                or any(f not in ("0x000", "0x001") for f in apple_meta.get("unique_flags", []))
                or idx in (3, 7, 11)
            ):
                with tempfile.TemporaryDirectory() as td:
                    tdp = pathlib.Path(td)
                    in_f = tdp / "chunk.raw"
                    pbzm_f = tdp / "chunk.pbzm"
                    out_f = tdp / "chunk.dec"
                    in_f.write_bytes(rust_dec)
                    subprocess.run(
                        [
                            str(LZRAVEN_CLI),
                            "pbzm-encode",
                            "--chunk-size",
                            "2097152",
                            "-i",
                            str(in_f),
                            "-o",
                            str(pbzm_f),
                        ],
                        check=True,
                    )
                    pbzm_bytes = pbzm_f.read_bytes()
                    assert pbzm_bytes[:4] == b"pbzm"
                    # Decode every chunk inside our pbzm with macOS's real oracle!
                    off = 12
                    apple_rebuilt = bytearray()
                    sub_chunks = 0
                    while off < len(pbzm_bytes):
                        c_unc, c_comp = struct.unpack_from(">QQ", pbzm_bytes, off)
                        off += 16
                        payload = pbzm_bytes[off : off + c_comp]
                        off += c_comp
                        if payload[:4] == b"\x2b\x00\xca\xec":
                            dec_c = oracle.decode(payload, c_unc + 64)
                            assert len(dec_c) == c_unc
                            apple_rebuilt.extend(dec_c)
                        else:
                            assert len(payload) == c_unc
                            apple_rebuilt.extend(payload)
                        sub_chunks += 1
                    assert bytes(apple_rebuilt) == rust_dec, "pbzm re-encode Rust->Apple mismatch!"
                    # Also decode via Rust CLI pbzm-decode
                    subprocess.run(
                        [str(LZRAVEN_CLI), "pbzm-decode", "-i", str(pbzm_f), "-o", str(out_f)],
                        check=True,
                    )
                    assert out_f.read_bytes() == rust_dec, "pbzm re-encode Rust->Rust mismatch!"
                    report["pbzm_reencode_tests"].append(
                        {
                            "payload": f"payload.{b:03d}",
                            "source_chunk_index": ci,
                            "uncompressed_bytes": unc,
                            "pbzm_bytes": len(pbzm_bytes),
                            "sub_chunks": sub_chunks,
                            "apple_oracle_verified": True,
                            "rust_cli_verified": True,
                        }
                    )
                    did_pbzm = True
                    pbzm_tested += 1

            tot_unc += unc
            tot_apple_comp += clen
            tot_apple_reenc += len(apple_reenc)
            tot_rust_comp += len(rust_comp)
            tot_apple_blocks += apple_meta.get("blocks", 0)
            tot_rust_blocks += rust_meta.get("blocks", 0)
            tot_rust_dec_s += t_rust_dec
            tot_apple_dec_s += t_apple_dec
            tot_rust_enc_s += t_rust_enc
            tot_apple_enc_s += t_apple_enc
            all_apple_flags.update(apple_meta.get("unique_flags", []))
            all_rust_flags.update(rust_meta.get("unique_flags", []))

            entry = {
                "payload": f"payload.{b:03d}",
                "chunk_index": ci,
                "uncompressed_bytes": unc,
                "apple_compressed_bytes": clen,
                "apple_reencoded_bytes": len(apple_reenc),
                "apple_ratio": round(unc / clen, 3) if clen else None,
                "apple_is_lzraven": apple_meta["is_lzraven"],
                "apple_blocks": apple_meta.get("blocks", 0),
                "apple_unique_flags": apple_meta.get("unique_flags", []),
                "rust_compressed_bytes": len(rust_comp),
                "rust_ratio": round(unc / len(rust_comp), 3),
                "rust_blocks": rust_meta.get("blocks", 0),
                "rust_unique_flags": rust_meta.get("unique_flags", []),
                "rust_decode_ms": round(t_rust_dec * 1000, 1),
                "apple_decode_ms": round(t_apple_dec * 1000, 1),
                "rust_encode_ms": round(t_rust_enc * 1000, 1),
                "apple_encode_ms": round(t_apple_enc * 1000, 1),
                "plaintext_sha256": sha256,
                "apple_to_rust_parity": True,
                "rust_to_apple_parity": True,
                "rust_to_rust_parity": True,
                "pbzm_container_roundtrip": did_pbzm,
            }
            report["chunks_tested"].append(entry)
            print(
                f"  [{idx + 1:2d}/{len(selected)}] payload.{b:03d}[{ci}] "
                f"unc={unc / (1024 * 1024):5.2f} MiB | "
                f"Apple={clen / (1024 * 1024):5.2f} MiB ({unc / clen:5.2f}x) flags={apple_meta.get('unique_flags', [])} | "
                f"Rust={len(rust_comp) / (1024 * 1024):5.2f} MiB ({unc / len(rust_comp):5.2f}x) flags={rust_meta.get('unique_flags', [])} | "
                f"a_enc={t_apple_enc * 1000:5.1f}ms r_enc={t_rust_enc * 1000:6.1f}ms"
                + (" [+pbzm]" if did_pbzm else "")
            )

    tot_mib = tot_unc / (1024 * 1024)
    report["totals"] = {
        "chunks_count": len(report["chunks_tested"]),
        "distinct_payload_buckets": len(set(c["payload"] for c in report["chunks_tested"])),
        "total_uncompressed_bytes": tot_unc,
        "total_uncompressed_mib": round(tot_mib, 2),
        "total_apple_compressed_bytes": tot_apple_comp,
        "total_apple_reencoded_bytes": tot_apple_reenc,
        "total_apple_ratio": round(tot_unc / tot_apple_comp, 3),
        "total_apple_reencoded_ratio": round(tot_unc / tot_apple_reenc, 3),
        "total_rust_compressed_bytes": tot_rust_comp,
        "total_rust_ratio": round(tot_unc / tot_rust_comp, 3),
        "rust_vs_apple_ota_bytes_delta": tot_rust_comp - tot_apple_comp,
        "rust_vs_apple_local_bytes_delta": tot_rust_comp - tot_apple_reenc,
        "apple_encode_mib_s": round(tot_mib / tot_apple_enc_s, 2) if tot_apple_enc_s else None,
        "rust_encode_mib_s": round(tot_mib / tot_rust_enc_s, 2) if tot_rust_enc_s else None,
        "apple_decode_mib_s": round(tot_mib / tot_apple_dec_s, 2) if tot_apple_dec_s else None,
        "rust_decode_mib_s": round(tot_mib / tot_rust_dec_s, 2) if tot_rust_dec_s else None,
        "total_apple_blocks": tot_apple_blocks,
        "total_rust_blocks": tot_rust_blocks,
        "all_apple_flags_observed": sorted(all_apple_flags),
        "all_rust_flags_observed": sorted(all_rust_flags),
        "pbzm_containers_verified": len(report["pbzm_reencode_tests"]),
        "all_apple_to_rust_exact_match": True,
        "all_rust_to_apple_exact_match": True,
        "all_rust_to_rust_exact_match": True,
    }

    out_path = pathlib.Path(__file__).resolve().parent.parent / "results" / "stage8_ota_100mb_roundtrip.json"
    out_path.write_text(json.dumps(report, indent=2) + "\n")
    print(f"\n=== Stage 8 Summary ===")
    print(json.dumps(report["totals"], indent=2))
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
