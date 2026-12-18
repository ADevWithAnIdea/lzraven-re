<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# LZRAVEN (`COMPRESSION_LZRAVEN`, `0xD05`) Clean-Room Reverse Engineering Archive

This repository documents the complete clean-room black-box reverse engineering,
reproducible probe harnesses, format specification, and verification evidence for
Apple's **LZRAVEN** compression format (`COMPRESSION_LZRAVEN`, algorithm enum `0xD05`)
and the OS 27+ **`pbzm`** OTA container format.

It accompanies the independent safe Rust implementation in `/Users/user/liblzraven-rs`
and is modeled after the auditable provenance conventions of
[`ADevWithAnIdea/mac-speaker-re`](https://github.com/ADevWithAnIdea/mac-speaker-re).

---

## Clean-Room Methodology & Legal Hygiene

Every finding, constant table, equation, and verification result in this repository
was obtained strictly from:

1. **Black-box I/O probing via Apple's public `<compression.h>` C API** — calling
   `compression_encode_buffer` and `compression_decode_buffer` (`0xD05`) via
   [`oracle/oracle.c`](oracle/oracle.c) on deterministic synthetic inputs, crafted
   rANS bitstreams, and self-compiled ARM64/x86-64 test binaries.
2. **Authorized architectural reference** — `SPEC.md` from
   [`anat0m1a/liblzraven`](https://github.com/anat0m1a/liblzraven/blob/main/SPEC.md)
   (explicitly authorized by the operator; **zero** `.c`/`.h`/`.py` source code or
   `docs/notes/*` files from that repository were read or ported).
3. **End-to-end verification against public macOS 27.3 OTA `pbzm` chunks** — fetched
   strictly via HTTP Range into ephemeral temporary storage (nothing proprietary is
   redistributed here).

**Strict exclusions enforced across this entire repository:**
- **Zero Apple binary inspection** — no disassembly, decompilation, `otool`,
  `objdump`, `nm`, `strings`, or `lldb` on any Apple binary (`libcompression.dylib`,
  dyld shared cache, `UpdateBrain`, etc.).
- **Zero proprietary Apple payloads or tuning files** — only clean-room harness code,
  format docs, and SHA-256 verification reports are stored here.

See [`PROVENANCE.md`](PROVENANCE.md) and [`SOURCES.md`](SOURCES.md) for the full
auditable record.

---

## Key Verified Findings & Subtle Details Beyond / Differing from `SPEC.md`

Every component of LZRAVEN was verified byte-for-byte against macOS 27.3 (Build
`26C5035r`). Several subtle implementation details and prose discrepancies vs
`SPEC.md` were uncovered directly by black-box probing:

1. **Deferred Post-Stream Inverse BCJ Pass (`block_flag_table`):**
   `SPEC.md` §2.3 sketches inverse BCJ per block, while §7.1 notes a 16 KiB
   `block-flag table`. Black-box multi-block tests proved that inverse BCJ filters
   **must run in a second pass after all blocks in the stream are decoded** —
   otherwise cross-block LZ77 matches and matched literals (`prev_byte`/`match_byte`)
   observe post-inverse-BCJ bytes instead of the filtered bytes the encoder matched
   against, immediately desynchronizing block 1+.
2. **Raw Blocks (`flags & 1`) Also Apply BCJ Filters:**
   Probing `flags = 0x003` (`raw | arm64`) and `flags = 0x005` (`raw | x86`) showed
   that macOS 27.3 applies inverse BCJ filters to raw/stored blocks too whenever
   `block_len >= 64` and flag bit 1 or 2 is set.
3. **ARM64 Alignment Phase Bits `[11:10]` Polarity:**
   `SPEC.md` §3.2 prose states offsetting by 1/2/3 gives `0xc02`/`0x802`/`0x402`
   (which applies when *slicing* 1/2/3 bytes off the front). Prepending 1/2/3 bytes
   produces `0x402`/`0x802`/`0xc02`: bits `[11:10]` directly encode the starting
   byte offset `phase = (flags >> 10) & 3` within the block (`off = phase, phase + 4, ...`).
4. **ARM64 BCJ Includes Both `BL` (24-bit wrap) and `ADRP` (20-bit linearized wrap):**
   - `BL` (`0x94..0x97`) only transforms when top 3 bits of `imm26` are `000` or `111`,
     wrapping modulo `2^24` words and sign-extending `24 -> 26` bits.
   - `ADRP` (`0x90/0xB0/0xD0/0xF0`) only transforms when `bits[23:22]` are `00` or `11`,
     unpacking the linearized 20-bit page offset `(w[30:29]<<18) | (w[22]<<17) | w[21:5]`,
     subtracting `pos >> 12` mod `2^20`, sign-extending `20 -> 21` bits, and repacking
     into ARM64 `immlo`/`immhi`.
5. **x86 BCJ (`0xE8`/`0xE9`) Uses 25-bit Signed Wraparound and Always Advances `i += 4`:**
   - Only transforms when `b[i+4]` is `0x00` or `0xFF`, reading 25-bit big-endian
     `((msb & 1) << 24) | be24(b[i+1..i+4])`, subtracting `pos + 1` mod `2^25`, and
     sign-extending `25 -> 32` bits little-endian.
   - On *any* `0xE8`/`0xE9` byte (matching or non-matching), the scanner advances by
     `i += 4` (landing on `b[i+4]`), NOT `i += 1` or `i += 5`.
   - When both ARM64 and x86 bits are set (`flags & 6 == 6`), **inverse x86 runs
     first, then inverse ARM64**.
6. **16-ary CDF Upper-Lane Rounding:**
   For `j < sym`, `cdf[j] += (32*(j+1) - cdf[j]) >> rate` (signed arithmetic shift);
   for `j >= sym`, `cdf[j] -= (cdf[j] - (16384 - 32*(15-j))) >> rate` (equivalently
   adding bias `(1 << rate) - 1` to the upper target before arithmetic right shift).
   Omitting the upper-lane bias causes an immediate off-by-1 CDF drift.
7. **Three Separate Matched-Literal Banks (`lam = 0, 1, 2`):**
   `RavGetLitLamContext` maps states `9..13 -> 0`, `{4,6,8} -> 1`, `{3,5,7} -> 2`,
   `{1,2} -> 3`, `0 -> 4`. Depths `0, 1, 2` each have independent `matched_hi[4][16]`
   (rate 6) and `matched_lo[16]` (rate 6) tables (80 CDFs × 3 = 240), while depths
   `3` and `4` share `normal_hi[4][4]` (16 CDFs, rate 7) and all unmatched/normal
   low nibbles share `normal_lo[4][4][16]` (256 CDFs, rate 7): `240 + 16 + 256 = 512`.
8. **Block Length Delta & `prev_block_len` Across Raw Blocks:**
   Coded block lengths are zigzag-delta-coded from `prev_block_len`, and raw blocks
   (`flags & 1`) do **not** update `prev_block_len`. The raw 8-bit first-literal
   bypass occurs only when stream output position `dst_pos == 0` (not on the first
   coded block if preceded by a raw block).

---

## Repository Structure

| Path | Description |
|---|---|
| [`docs/FORMAT.md`](docs/FORMAT.md) | Complete normative format specification derived & verified via black-box probing |
| [`PROVENANCE.md`](PROVENANCE.md) | Auditable clean-room provenance record & verification summary |
| [`SOURCES.md`](SOURCES.md) | Durable external resource attribution log |
| [`oracle/`](oracle/) | Minimal C/Python black-box oracle wrapper around public `<compression.h>` (`0xD05`) + rANS probe craftsman |
| [`experiments/`](experiments/) | Progressive black-box probe scripts (Stages 0 through 8) |
| [`results/`](results/) | Captured JSON verification reports (`stage0_header.json`, `stage3_dfa.json`, `stage7_ota_pbzm_e2e.json`, `stage8_ota_100mb_roundtrip.json`, `MANIFEST.json`) |

---

## Reproducing the Experiments

On macOS 27.x (with Xcode Command Line Tools and Rust toolchain installed):

```sh
# Stage 0 & 1: Stream header, quantized dictionary sizes, block framing, rANS state layout
python3 experiments/stage0_header.py
python3 experiments/stage1_blocks_and_rans_init.py
python3 experiments/stage1b_payload_anatomy.py
python3 experiments/stage1c_block_header_bits.py
python3 experiments/stage1d_init_states.py

# Stage 2: 8-state rANS init, command CDFs (lit_state_count / mat_state_count), adaptation
python3 experiments/stage2a_rans_init_verify.py
python3 experiments/stage2b_cdf_probe.py
python3 experiments/stage2e_cdfs_and_adapt.py

# Stage 3: Distances, rep slots, 512 literal CDFs, 62 length/dist CDFs, 14-state DFA, full non-BCJ decoder
python3 experiments/stage3a_distances_and_reps.py
python3 experiments/stage3g_matched_and_depths.py
python3 experiments/stage3l_learn_dfa.py
python3 experiments/stage3m_verify_decoder_vs_oracle.py

# Stage 4: ARM64 & x86 BCJ filters + multi-block deferred BCJ verification
python3 experiments/stage4a_bcj_filters.py
python3 experiments/stage4b_bcj_exact_spec.py
python3 experiments/stage4c_bcj_verify_real.py
python3 experiments/stage4d_edge_cases_and_pbzm.py

# Stage 7: End-to-end live macOS 27.3 pbzm OTA decompression + AID48 SHA-256 verification
python3 experiments/stage7_ota_pbzm_e2e.py

# Stage 8: 128 MiB live macOS 27.3 pbzm OTA bidirectional roundtrip (Apple <-> Rust & pbzm re-encode)
python3 experiments/stage8_ota_100mb_roundtrip.py
```

---

## License

Licensed under the GNU General Public License v2.0 or later (`GPL-2.0-or-later`).
See [`LICENSE`](LICENSE).
