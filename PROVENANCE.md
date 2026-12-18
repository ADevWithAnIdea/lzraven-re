<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# Clean-Room Provenance Record

This document records the complete clean-room provenance of the LZRAVEN (`0xD05`)
format specification in [`docs/FORMAT.md`](docs/FORMAT.md) and its independent Rust
reimplementation in `/Users/user/liblzraven-rs`.

## 1. Host Environment

- **OS:** macOS 27.3 (Build `26C5035r`), `arm64-apple-darwin27.3.0`
- **Compiler:** Apple clang 21.0.0 (`clang-2100.4.1.1`)
- **Rust Toolchain:** `rustc 1.100.1` / `cargo 1.100.1`
- **Oracle Interface:** [`oracle/oracle.c`](oracle/oracle.c) compiled against Apple's
  public `<compression.h>` and `-lcompression`.

## 2. Clean-Room Black-Box Methodology

Every normative detail in `docs/FORMAT.md` and every line of Rust in `liblzraven-rs`
was derived through deterministic black-box experiments calling only Apple's public
`compression_encode_buffer` and `compression_decode_buffer` functions:

1. **Direct Bit-Sensitivity Probing (Stages 0–1):**
   Feeding controlled plaintexts (varying lengths, zero-filled tails, and single-bit
   tail perturbations `1 << b` for `b = 0..31`) into `compression_encode_buffer` and
   single-bit payload mutations into `compression_decode_buffer` revealed:
   - Exact 8-byte stream header (`0xECCA002B`, 26 reserved zero bits, 6-bit quantized
     dictionary index).
   - Exact 8-state rANS initialization protocol (state 0 initialized from `words[0]`,
     states `1..=7` unpacked sequentially from state 0 via `(lo: 32b, k: 5b, hi: kb)`
     bypass reads).
   - Exact block-length zigzag delta coding relative to `prev_block_len`, and the
     `dst_pos == 0` raw 8-bit first-byte bypass.

2. **Active Decoder-Oracle CDF X-Ray Probing (Stages 2–3):**
   Because rANS decode computes `x' = freq * (x >> 14) + (x & 0x3FFF) - cum` and
   stores `(uint32_t)st[slot]` into the 32-byte block tail, crafting a block with
   `add_sym(v, 1)` on an unused tail slot with `tail_u32[slot] = 0` vs `1` reads out
   the exact `(cum, freq)` pair of **any** binary probability or 16-ary CDF entry
   directly from Apple's decoder in two oracle calls:
   - Extracted all 16 entries of `lit_state_count` (`[17,1,1,1,1,1,1,17,17,1,1,1,1,1,1,1]`)
     and `mat_state_count` (`[17,17,17,1,1,1,1,1,1,1,1,1,1,1,1,1]`).
   - Verified binary probability adaptation (`>> 5`) and AV1/Daala 16-ary CDF
     adaptation, including the exact upper-lane rounding rule
     `cdf[j] -= (cdf[j] - hi) >> rate` (equivalent to adding `(1 << rate) - 1` bias
     to `hi`) across multi-hit probes.
   - Mapped all 588 16-ary CDFs (`14` command + `512` literal + `62` length/distance)
     and measured each context's exact index dimensions and adaptation rate (`6` vs `7`).
   - Derived the closed-form distance formula across classes `0..=6` and verified
     repeat-distance slot rotation (`rep0..rep3`).

3. **Black-Box Automaton Learning of the 14-State DFA (Stage 3l):**
   Using state-tagging on `cmd_cdf[state]` (mutating an untouched command entry from
   `256` to `501` via a probe command, resetting to state 0 via 4 literals, and
   measuring whether candidate paths observe the mutated entry), BFS equivalence
   probing independently discovered all 14 reachable states and all `17 x 14`
   transitions of `RavUpdateState`, matching `RavGetLitLamContext = [4,3,3,2,1,2,1,2,1,0,0,0,0,0]`.

4. **Black-Box Executable BCJ Filter Identification (Stage 4):**
   Sweeping all 256 top bytes for ARM64 (`flags & 0x002`), all 256 opcodes and 256
   MSB values for x86 (`flags & 0x004`), single-bit `ADRP` permutations, `BL`/`ADRP`
   range masks, alignment phases `bits [11:10]`, `< 64B` threshold, raw-block BCJ
   behavior, `flags = 0x006` ordering (x86 before ARM64), and multi-block cross-block
   LZ77 interaction (proving deferred post-stream BCJ execution) yielded 100%
   bit-exact inverse filters, verified on self-compiled linked ARM64 and x86-64
   dylibs.

5. **Differential, Fuzz, and Live macOS 27.3 OTA Verification (Stages 5–7):**
   - `liblzraven-rs` passed 100% of unit tests, 2,000 adversarial random/malformed
     fuzz inputs (zero panics), 400+ randomized differential corpus inputs, 300
     single-bit-flip differential checks (`weaker = 0`), multi-block ARM64 (phases
     `0..3`), x86-64, and `0x006` mixed binaries.
   - Live HTTP-Range end-to-end verification against Apple's public macOS 27.3 OTA
     ZIP decompressed 6 real `pbzm` chunks (42.50 MB plaintext) with 100%
     byte-for-byte parity against macOS `libcompression` and compiled the extracted
     `AID48` speaker tunings via `beatdrop.py` to all 3 exact expected SHA-256
     digests.

## 3. Strict Exclusions Enforced

- **Zero Apple binary inspection:** No `otool`, `objdump`, `nm`, `strings`, `lldb`,
  disassembler, or decompiler was ever run on any Apple binary.
- **Zero third-party source code read:** Only the authorized `SPEC.md` document from
  `anat0m1a/liblzraven` was read; no `.c`/`.h`/`.py` source files or notes were read.
- **Zero proprietary Apple data committed:** No Apple OTA chunks, Mach-O binaries,
  or `.dspg`/`.austrip` tuning files are stored in this repository.
