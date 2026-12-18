<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# External Sources & Remote Resource Attribution

This file is a durable provenance log of every external remote resource consulted
during the clean-room reverse-engineering of Apple's LZRAVEN (`COMPRESSION_LZRAVEN`,
enum `0xD05`) format and `pbzm` container, and during the implementation of
`liblzraven-rs`.

## Authorized External Resources Used

1. **`anat0m1a/liblzraven` — `SPEC.md` only**
   - URL: <https://github.com/anat0m1a/liblzraven/blob/main/SPEC.md>
   - Raw URL: <https://raw.githubusercontent.com/anat0m1a/liblzraven/main/SPEC.md>
   - Authorization: Explicitly authorized by the project operator for architectural
     reference.
   - Scope of use: Read **only** `SPEC.md` for high-level format overview (stream
     magic `0xECCA002B`, 8-way interleaved adaptive rANS with `M = 2^14`, 14-state
     LZMA-family grammar, length ladder formula, 588-CDF model footprint, `pbzm`
     container overview). **Zero** source files (`*.c`, `*.h`, `*.py`) or
     implementation notes (`docs/notes/*`) from `anat0m1a/liblzraven` were read,
     copied, or ported. Every exact constant table, bit layout, CDF update rule,
     DFA transition, distance formula, and BCJ filter rule was independently derived
     via clean-room black-box probing against macOS 27.3's public `<compression.h>`.

2. **Apple Public `<compression.h>` SDK Header & Public `libcompression` API**
   - Local SDK path: `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/compression.h`
   - Public C APIs invoked: `compression_encode_buffer`, `compression_decode_buffer`,
     `compression_encode_scratch_buffer_size`, `compression_decode_scratch_buffer_size`
     with `COMPRESSION_LZRAVEN = 0xD05` linked via `-lcompression` on macOS 27.3
     (Build `26C5035r`).
   - Scope of use: Strictly black-box I/O oracle. Zero Apple binaries
     (`libcompression.dylib`, dyld shared cache, `UpdateBrain`, etc.) were
     disassembled, decompiled, inspected with `otool`/`objdump`/`nm`/`strings`/`lldb`,
     or otherwise introspected.

3. **`ADevWithAnIdea/mac-speaker-re` — Public `README.md` & Directory Layout**
   - URL: <https://github.com/ADevWithAnIdea/mac-speaker-re>
   - Scope of use: Consulted only for repository structure, clean-room provenance
     documentation style, and evidence-archive conventions.

4. **Apple Public macOS 27.3 OTA Package (End-to-End Verification Only)**
   - URL: <https://updates.cdn-apple.com/2026FallFCS/4f6f8d37-5331-4804-ac1c-7d5c26c2a8b4/com_apple_MobileAsset_MacSoftwareUpdate/0c9d0b6968cd148c7b2ce8bf7e554e47e09d4d38.zip>
   - Scope of use: Accessed strictly via HTTP Range requests during Stage 7
     verification to decompress `payload.000` (4 chunks, 25.72 MB) and locate/extract
     `System/Library/Audio/Tunings/AID48/` into an ephemeral temporary directory for
     `beatdrop.py` SHA-256 verification. Zero proprietary Apple payload bytes or
     tuning files are stored or redistributed in this repository or in `liblzraven-rs`.

5. **GNU General Public License v2 Text**
   - URL: <https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt>
   - Scope of use: Standard `LICENSE` file text for `GPL-2.0-or-later` licensing.

## Confirmation of Clean-Room Compliance

- Zero Apple binaries were disassembled, decompiled, or introspected in any way.
- Zero source code from `anat0m1a/liblzraven` or any other third-party LZRAVEN
  implementation was read or copied.
- Zero proprietary Apple OTA payloads or audio tuning files are included in this
  repository.
