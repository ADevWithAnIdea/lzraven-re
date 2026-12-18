# SPDX-License-Identifier: GPL-2.0-or-later
"""Python ctypes wrapper around the public <compression.h> black-box oracle."""

import ctypes
import pathlib
import subprocess

ORACLE_DIR = pathlib.Path(__file__).resolve().parent
ORACLE_C = ORACLE_DIR / "oracle.c"
ORACLE_DYLIB = ORACLE_DIR / "liboracle.dylib"


def _ensure_built() -> pathlib.Path:
    if not ORACLE_DYLIB.exists() or ORACLE_DYLIB.stat().st_mtime < ORACLE_C.stat().st_mtime:
        subprocess.run(
            [
                "clang",
                "-O2",
                "-shared",
                "-fPIC",
                str(ORACLE_C),
                "-lcompression",
                "-o",
                str(ORACLE_DYLIB),
            ],
            check=True,
        )
    return ORACLE_DYLIB


_lib = ctypes.CDLL(str(_ensure_built()))

_lib.lzraven_oracle_encode_scratch_size.argtypes = []
_lib.lzraven_oracle_encode_scratch_size.restype = ctypes.c_size_t

_lib.lzraven_oracle_decode_scratch_size.argtypes = []
_lib.lzraven_oracle_decode_scratch_size.restype = ctypes.c_size_t

_lib.lzraven_oracle_encode.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.lzraven_oracle_encode.restype = ctypes.c_size_t

_lib.lzraven_oracle_decode.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.lzraven_oracle_decode.restype = ctypes.c_size_t


def encode_scratch_size() -> int:
    return int(_lib.lzraven_oracle_encode_scratch_size())


def decode_scratch_size() -> int:
    return int(_lib.lzraven_oracle_decode_scratch_size())


def encode(data: bytes, dst_cap: int = 0) -> bytes:
    if dst_cap <= 0:
        dst_cap = max(len(data) * 2 + 4096, 65536)
    dst = ctypes.create_string_buffer(dst_cap)
    src_buf = ctypes.create_string_buffer(data, len(data)) if data else None
    n = _lib.lzraven_oracle_encode(dst, dst_cap, src_buf, len(data))
    if n == 0 and len(data) > 0:
        raise RuntimeError(f"compression_encode_buffer failed (src_len={len(data)}, dst_cap={dst_cap})")
    return dst.raw[:n]


def decode(comp: bytes, dst_cap: int) -> bytes:
    """Decode LZRAVEN stream; returns b'' on failure (or empty decode)."""
    dst = ctypes.create_string_buffer(max(dst_cap, 1))
    src_buf = ctypes.create_string_buffer(comp, len(comp)) if comp else None
    n = _lib.lzraven_oracle_decode(dst, dst_cap, src_buf, len(comp))
    return dst.raw[:n]
