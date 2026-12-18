<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# LZRAVEN (`0xD05`) & `pbzm` Format Specification (Clean-Room Verified)

This document specifies Apple's **LZRAVEN** (`COMPRESSION_LZRAVEN`, algorithm enum
`0xD05`) compression format and the **`pbzm`** container format used in macOS/iOS 27+
OTA payloads. Architectural context was referenced from `SPEC.md` of
[`anat0m1a/liblzraven`](https://github.com/anat0m1a/liblzraven/blob/main/SPEC.md);
every exact bit layout, table entry, update equation, state transition, and BCJ
filter rule below was independently derived and verified via clean-room black-box
probing against macOS 27.3's public `<compression.h>` API.

---

## 1. Stream Header (8 Bytes)

All multi-byte integer fields in LZRAVEN streams are **little-endian**.

```text
offset  type  field
0x00    u32   magic   == 0xECCA002B  (bytes: 2B 00 CA EC)
0x04    u32   params  bits [25:0] MUST be 0; bits [31:26] = dict_index (0..63)
```

Quantized dictionary size represented by `dict_index = params >> 26`:

```text
dict_size(i) = (4 + (i & 3)) << (14 + (i >> 2))    // 64 KiB .. 3.5 GiB
```

- Verified across 28 input sizes from `0 B` to `16 MiB` in `experiments/stage0_header.py`.
- Decoder validation: rejects any non-zero bit in `params[25:0]`, accepts all 64
  values of `dict_index` in `params[31:26]`, and does not use `dict_index` as a
  window bound (matches reference the caller's output buffer directly).

---

## 2. Block Framing & Terminator

Following the 8-byte stream header is a sequence of blocks terminated by a mandatory
`u32` word `0x00000000`.

Each non-zero block header is a little-endian `u32`:

```text
bits [31:12]  payload_size  (bytes immediately following this u32 header)
bits [11:0]   flags:
  bit  0      0x001  raw/stored block (payload copied verbatim into output)
  bit  1      0x002  ARM64 BCJ filter applied
  bit  2      0x004  x86 CALL/JMP BCJ filter applied
  bits [9:3]         reserved (ignored by macOS decoder)
  bits [11:10]       ARM64 BCJ alignment phase (0..3)
```

- Every coded block decodes to `[64, 524288]` bytes (512 KiB max; all non-final
  blocks emitted by Apple's encoder are 512 KiB).
- The adaptive probability model, 14-state machine, repeat-distance slots
  `rep0..rep3`, and `prev_block_len` **persist across all blocks** in a stream.
- Raw blocks (`flags & 1`) do **not** modify the model, state, `reps`, or
  `prev_block_len`, and still participate in the post-stream inverse BCJ pass if
  `flags & 6 != 0` and `block_len >= 64`.

---

## 3. 8-Way Interleaved Adaptive rANS Coder

Each coded block payload consists of little-endian `u32` words (`payload_size >= 4`
and `payload_size % 4 == 0`).

### 3.1 Constants

- Probability scale: `M = 2^14 = 16384` (`PROB_BITS = 14`, `PROB_MASK = 0x3FFF`)
- State width: 64-bit unsigned (`u64`), 8 states `st[0..7]`
- Renormalization threshold: `L = 2^32`, refill radix `b = 2^32` (forward `u32` stream)
- Round-robin slot schedule: `slot` starts at `0`, advances `slot = (slot + 1) & 7`
  on every bypass, binary, or 16-ary decode.

### 3.2 Renormalization & Primitives

```text
renorm(s):
    if st[s] < (1 << 32):
        st[s] = (st[s] << 32) | read_next_u32()

bypass_from(s, nbits):
    if nbits == 0: return 0
    renorm(s)
    val = st[s] & ((1 << nbits) - 1)
    st[s] >>= nbits
    return val
```

### 3.3 8-State Initialization Protocol

Verified via single-bit tail perturbation (`experiments/stage1d_init_states.py` and
`experiments/stage2a_rans_init_verify.py`):

```text
st[0] = words[0]
word_idx = 1
for i in 1..=7:
    lo = bypass_from(0, 32)
    k  = bypass_from(0, 5)
    hi = bypass_from(0, k)
    st[i] = (((1 << k) | hi) << 32) | lo
slot = 0
```

### 3.4 Coded Block Header Symbols

1. **Block length delta** (relative to `prev_block_len`, initially `0`):
   ```text
   nb = bypass(5)              // slot 0
   if nb == 0:
       delta = 0               // does NOT consume slot 1
   else:
       raw_v = (1 << nb) | bypass(nb)   // slot 1
       delta = +(raw_v >> 1) if (raw_v & 1) else -(raw_v >> 1)
   block_len = prev_block_len + delta
   prev_block_len = block_len
   ```
2. **Initial raw byte** (only when stream output position `dst_pos == 0`):
   ```text
   if dst_pos == 0:
       emit_byte(bypass(8))    // slot 2
   ```

### 3.5 Binary & 16-Ary Decode and Adaptation

**Binary decode (`prob` initialized to `8192`):**

```text
renorm(slot)
r = st[slot] & 0x3FFF
if r < prob:
    st[slot] = prob * (st[slot] >> 14) + r
    prob += (16384 - prob) >> 5
    return 1 (match)
else:
    st[slot] = (16384 - prob) * (st[slot] >> 14) + (r - prob)
    prob -= prob >> 5
    return 0 (literal)
```

**16-ary decode (`cdf[0..15]` inclusive prefix sums with `cdf[15] == 16384`):**

```text
renorm(slot)
r = st[slot] & 0x3FFF
sym = smallest j in 0..15 with r < cdf[j]
cum  = 0 if sym == 0 else cdf[sym - 1]
freq = cdf[sym] - cum
st[slot] = freq * (st[slot] >> 14) + (r - cum)

// Adaptation (verified exact in experiments/stage3b_adapt_dist_rep.py):
for j in 0..14:
    if j < sym:
        lo = 32 * (j + 1)
        cdf[j] += (lo - cdf[j]) >> rate              // arithmetic shift right
    else:
        hi = 16384 - 32 * (15 - j)
        cdf[j] -= (cdf[j] - hi) >> rate              // equiv: += (hi + (1<<rate)-1 - cdf[j]) >> rate
```

### 3.6 End-of-Block Coded Region & Uncoded 32-Byte Tail

The symbol loop runs while `dst_pos < block_start + block_len - 32` (`coded_end`).
No match may write past `coded_end` (`pos + length <= coded_end` is strictly enforced).
Once `dst_pos == coded_end`:

- All `u32` words of the block payload must have been consumed (`word_idx == word_count`).
- Every well-formed Apple-encoded block satisfies `st[i] >> 32 == 1` for all `i in 0..7`.
- The final 32 bytes of the block are `(uint32_t)st[0..7]` written in little-endian order.

---

## 4. Adaptive Model (56 Binary + 588 16-Ary CDFs) & 14-State DFA

### 4.1 14-State Machine

Derived completely by black-box state-equivalence probing in `experiments/stage3l_learn_dfa.py`:

- States `0..=8`: literal states (command CDF initialized from `lit_state_count`)
- States `9..=13`: match states (command CDF initialized from `mat_state_count`)
- `LIT_LAM_CTX[14] = [4, 3, 3, 2, 1, 2, 1, 2, 1, 0, 0, 0, 0, 0]`

| Command class | `state < 9` | `state >= 9` |
|---|---|---|
| Literal (`cmd = 16`) | `NEXT_LIT[state]` | `NEXT_LIT[state]` |
| Fresh match (`cmd = 0..6`) | `9` | `12` |
| Short rep (`cmd = 7`) | `11` | `13` |
| Rep short/long (`cmd = 8..15`) | `10` | `13` |

Where `NEXT_LIT[14] = [0, 0, 0, 1, 3, 1, 5, 2, 7, 4, 6, 8, 4, 6]`.

### 4.2 Initial Command CDFs (`×256`, sum = `16384`)

- `lit_state_count[16] = [17, 1, 1, 1, 1, 1, 1, 17, 17, 1, 1, 1, 1, 1, 1, 1]`
- `mat_state_count[16] = [17, 17, 17, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]`

All other 16-ary CDFs initialize to uniform `1024 * (j + 1)`.

### 4.3 Complete Context Map (588 CDFs) & Adaptation Rates

| Group | Dimensions | Count | Rate |
|---|---|---:|---:|
| `is_match` (binary) | `[14 states][4 pos&3]` | (56 bin) | 5 |
| `cmd` | `[14 states]` | 14 | 6 |
| `lit_mat_hi` | `[3 lam 0..2][4 prev>>6][16 match>>4]` | 192 | 6 |
| `lit_mat_lo` | `[3 lam 0..2][16 match&15]` | 48 | 6 |
| `lit_norm_hi` | `[4 prev>>6][4 pos&3]` | 16 | 7 |
| `lit_norm_lo` | `[4 prev>>6][4 pos&3][16 hi]` | 256 | 7 |
| `rep_short` | `[4 pos&3]` | 4 | 6 |
| `match_s1` | `[7 dist_class][4 pos&3]` | 28 | 6 |
| `match_esc10` | `[1]` | 1 | 6 |
| `match_rung2` | `[4 pos&3]` | 4 | 6 |
| `match_esc14` | `[1]` | 1 | 6 |
| `rep_s1` | `[4 pos&3]` | 4 | 6 |
| `rep_esc10` | `[1]` | 1 | 6 |
| `rep_rung2` | `[4 pos&3]` | 4 | 6 |
| `rep_esc14` | `[1]` | 1 | 6 |
| `dist_d1` | `[7 dist_class]` | 7 | 7 |
| `dist_d2` | `[7 dist_class]` | 7 | 7 |
| **Total 16-ary CDFs** | `14 + 512 + 62` | **588** | — |

---

## 5. Symbol Grammar

At each position `pos` (`pos_state = pos & 3`):

1. Decode `is_match[state][pos_state]`.
2. **If literal (`0`):**
   - `p2 = out[pos - 1] >> 6`, `lam = LIT_LAM_CTX[state]`.
   - If `lam < 3`:
     - `mb = out[pos - rep0]`, `m_hi = mb >> 4`.
     - `hi = sym16(lit_mat_hi[lam][p2][m_hi], rate=6)`.
     - If `hi == m_hi`: `lo = sym16(lit_mat_lo[lam][mb & 15], rate=6)`.
     - Else: `lo = sym16(lit_norm_lo[p2][pos_state][hi], rate=7)`.
   - Else (`lam` is `3` or `4`):
     - `hi = sym16(lit_norm_hi[p2][pos_state], rate=7)`.
     - `lo = sym16(lit_norm_lo[p2][pos_state][hi], rate=7)`.
   - Emit `(hi << 4) | lo`, update `state = NEXT_LIT[state]`.
3. **If command (`1`):**
   - Decode `cmd = sym16(cmd_cdf[state], rate=6)`:
     - `cmd in 0..=6` (**fresh match**):
       - `len = 2 + decode_ladder(match_s1[cmd], match_esc10, match_rung2, match_esc14, pos_state)`
       - `d1 = sym16(dist_d1[cmd], rate=7)`
       - `d2 = sym16(dist_d2[cmd], rate=7)`
       - If `cmd == 0`: `dist = (d1 << 4) + d2 + 1` (no bypass read).
       - Else: `kk = 4 * cmd + (d1 >> 2)`, `bval = bypass(kk - 2)`,
         `dist = ((4 + (d1 & 3)) << (kk + 2)) + (bval << 4) + d2 + 1`.
       - Slide `reps = [dist, rep0, rep1, rep2]`.
     - `cmd == 7` (**short rep**): `len = 1`, `dist = rep0` (`reps` unchanged).
     - `cmd in 8..=11` (**rep short**, `r = cmd - 8`):
       - `len = 2 + sym16(rep_short[pos_state], rate=6)`, `dist = reps[r]`, promote `reps[r]` to `rep0`.
     - `cmd in 12..=15` (**rep long**, `r = cmd - 12`):
       - `len = 18 + decode_ladder(rep_s1, rep_esc10, rep_rung2, rep_esc14, pos_state)`,
         `dist = reps[r]`, promote `reps[r]` to `rep0`.
   - Length ladder (`v in 0..=330`):
     - `s1 <= 9`: `v = s1`
     - `s1 == 10`: `v = 10 + sym16(esc10, 6)`
     - `s1 in 11..=13`: `v = 16 * s1 + sym16(rung2[pos_state], 6) - 150`
     - `s1 == 14`: `e = sym16(esc14, 6); r2 = sym16(rung2[pos_state], 6); v = 16 * (e + 14) + r2 - 150`
     - `s1 == 15`: `v = 330`
   - Validate `1 <= dist <= pos` and `pos + len <= coded_end`, copy `len` bytes from `pos - dist` (handling overlap when `dist < len`).
   - Repeat slots `rep0..rep3` initialize to `[1, 1, 1, 1]`.

---

## 6. Executable (BCJ) Filters

Inverse BCJ filters are recorded per block during decoding and applied in a
**post-stream pass** over all blocks with `(flags & 6) != 0` and `block_len >= 64`.
All address offsets are stream-global (`block_start + off`). When both bits 1 and 2
are set (`flags & 6 == 6`), **inverse x86 runs first, then inverse ARM64**.

### 6.1 Inverse x86 Filter (`flags & 0x004`)

```text
i = 0
while i + 4 < block_len:
    idx = block_start + i
    if buf[idx] in {0xE8, 0xE9}:
        msb = buf[idx + 4]
        if msb == 0x00 or msb == 0xFF:
            v25 = ((msb & 1) << 24) | (buf[idx+1] << 16) | (buf[idx+2] << 8) | buf[idx+3]
            r25 = (v25 - (idx + 1)) & 0x01FFFFFF
            val = (r25 | 0xFE000000) if (r25 & 0x01000000) else r25
            write_u32_le(buf, idx + 1, val)
        i += 4
    else:
        i += 1
```

### 6.2 Inverse ARM64 Filter (`flags & 0x002`, `phase = (flags >> 10) & 3`)

```text
off = phase
while off + 4 <= block_len:
    pos = block_start + off
    w = read_u32_le(buf, pos)
    if (w & 0xFC000000) == 0x94000000:                     // BL
        top3 = w & 0x03800000
        if top3 == 0 or top3 == 0x03800000:
            v24 = ((w & 0x00FFFFFF) - (pos >> 2)) & 0x00FFFFFF
            imm26 = (v24 | 0x03000000) if (v24 & 0x00800000) else v24
            write_u32_le(buf, pos, 0x94000000 | imm26)
    elif (w & 0x9F000000) == 0x90000000:                   // ADRP
        mid2 = (w >> 22) & 3
        if mid2 == 0 or mid2 == 3:
            v20 = (((w >> 29) & 3) << 18) | ((mid2 & 1) << 17) | ((w >> 5) & 0x1FFFF)
            r20 = (v20 - (pos >> 12)) & 0xFFFFF
            imm21 = (r20 | 0x100000) if (r20 & 0x80000) else r20
            immlo = imm21 & 3
            immhi = (imm21 >> 2) & 0x7FFFF
            nw = (w & 0x9F00001F) | (immlo << 29) | (immhi << 5)
            write_u32_le(buf, pos, nw)
    off += 4
```

---

## 7. `pbzm` Container Format

Used in Apple OS 27+ OTA payloads (`payload.000`, `payload.025`, `payload.026`, etc.),
identical in framing to `pbzx` with magic `pbzm` and LZRAVEN replacing xz:

```text
Header (12 bytes):
  0x00  [u8; 4]  magic       == "pbzm"
  0x04  u64_be   chunk_size  (typically 8,388,608 = 8 MiB)

Repeated chunk records until EOF:
  +0x00  u64_be  uncompressed_size
  +0x08  u64_be  compressed_size
  +0x10  [u8; compressed_size]  payload
```

- If `compressed_size == uncompressed_size`, the chunk payload is stored raw.
- Otherwise the chunk payload is a standalone LZRAVEN stream (`0xECCA002B`) whose
  decompressed length equals `uncompressed_size`.
- Because LZRAVEN frames output into independent 512 KiB blocks (starting with block
  0's header at offset `0x08`), an HTTP-Range consumer can probe the leading YAA path
  of an 8 MiB `pbzm` chunk by fetching only `12 + block0_payload_size` bytes and
  running `decode_prefix()`.

---

## 8. Encoder & Forward/Inverse Symmetry

Verified bidirectionally against macOS 27.3 `compression_decode_buffer(..., 0xD05)`
across 5,000+ synthetic/fuzzed/local inputs and 128 MiB of real macOS 27.3 OTA payloads
(`results/stage8_ota_100mb_roundtrip.json`).

### 8.1 Pre-Stream Forward BCJ Pass

Because the decoder applies inverse BCJ filters in a **deferred post-stream pass**
(so cross-block LZ77 matches copy bytes before inverse BCJ runs), a conforming encoder
must apply the **forward BCJ filters in a pre-stream pass** over all 512 KiB blocks
(`block_len >= 64`) before running LZ77 matching across the transformed buffer.

When both ARM64 and x86 filters are active on a block (`flags & 6 == 6`), the encoder
runs **forward ARM64 first, then forward x86** (exact mirror of the decoder's inverse
x86 first, then inverse ARM64).

- **Forward ARM64 (`BL` + `ADRP`):**
  - `BL` (`(w & 0xFC000000) == 0x94000000`): matches when `(w & 0x03800000)` is
    `0x00000000` or `0x03800000` (exact same guard as inverse); replaces
    `v24 = ((w & 0x00FFFFFF) + (pos >> 2)) & 0x00FFFFFF`, sign-extending bit 23 into
    bits `[25:24]`. Because `(v24 + k - k) & 0xFFFFFF == v24` and the sign-extension
    always produces top-3 bits `000` or `111`, forward and inverse are exact bijections.
  - `ADRP` (`(w & 0x9F000000) == 0x90000000`): matches when `imm21`'s top 2 bits
    `(w >> 22) & 3` are `0` or `3`; forms `r20 = ((w >> 29) & 3) | (((w >> 5) & 0x3FFFF) << 2)`,
    adds `(pos >> 12)` modulo `2^20`, and packs `v20` into the decoder's linearized
    bit layout (`immlo = (v20 >> 18) & 3`, `bit22 = (v20 >> 17) & 1`, `bit23 = bit22`,
    `bits[21:5] = v20 & 0x1FFFF`). Exact bijection with Section 6.2.
- **Forward x86 (`E8`/`E9`):**
  - Scans `i = 0` while `i + 4 < block_len`. Whenever `buf[idx] in {0xE8, 0xE9}`:
    reads `le32 = read_u32_le(buf, idx + 1)`. If `(le32 >> 24) in {0x00, 0xFF}`,
    computes `v25 = (le32 + (idx + 1)) & 0x01FFFFFF` and writes big-endian bytes
    `buf[idx+1] = (v25 >> 16) & 0xFF`, `buf[idx+2] = (v25 >> 8) & 0xFF`,
    `buf[idx+3] = v25 & 0xFF`, `buf[idx+4] = 0xFF if (v25 & 0x01000000) else 0x00`.
    Advances `i += 4` unconditionally on `0xE8`/`0xE9` (exact match with Section 6.1).

### 8.2 Two-Pass Interleaved Adaptive rANS Encoding

Because the 588 CDFs and 56 binary probabilities adapt **forward** during decoding
while rANS encodes symbols in **reverse** (LIFO), each coded block is encoded in two
passes:

1. **Forward pass (model + symbol recording):**
   - Snapshot `(model, reps, dfa_state, prev_block_len)` before the block so an
     incompressible block can cleanly roll back and emit a raw block (`flags | 1`).
   - Record the block-length delta (`nb = bypass(5)`, and if `nb > 0`, `bypass(nb)`),
     plus the raw first byte (`bypass(8)`) if `dst_pos == 0`.
   - Run LZ77 match finding (`rep0..rep3` + hash-chain fresh matches) through
     `coded_end = block_end - 32`, recording each `(lane, op)` using the **pre-update**
     CDF/probability snapshot and immediately advancing the model identically to the
     decoder.
2. **Backward pass (rANS emission):**
   - Initialize all 8 lane states to `st[l] = 1 << 32` (`state >> 32 == 1` satisfies
     the decoder's strict end-of-block invariant).
   - Replay recorded `(lane, op)` entries in reverse order:
     - **Bypass (`nb` bits, `val`):** if `st[l] >= (1 << (64 - nb))`, push
       `(st[l] as u32)` to the reversed word buffer and `st[l] >>= 32`; then
       `st[l] = (st[l] << nb) | val`.
     - **Binary (`p` in `1..=16383`, `bit`):** `freq = p` (`start = 0`) for `bit == 0`,
       `freq = 16384 - p` (`start = p`) for `bit == 1`. Renormalize while
       `st[l] >= (freq << 50)` (pushing low `u32`, `st[l] >>= 32`), then
       `st[l] = ((st[l] / freq) << 14) + (st[l] % freq) + start`.
     - **16-ary CDF (`freq = hi - lo`, `start = lo`):** same renormalization threshold
       `freq << 50` and update `((st[l] / freq) << 14) + (st[l] % freq) + start`.
   - Pack lanes `7` down to `1` into lane `0` (reverse of the decoder's `1..=7` unpack):
     for `i` in `7..=1`: split `st[i]` into `lo = st[i] as u32` and `hi_full = st[i] >> 32`
     (`k = 63 - hi_full.leading_zeros()`, `hi = hi_full ^ (1 << k)`), then push bypass
     `hi` (`k` bits), bypass `k` (`5` bits), and bypass `lo` (`32` bits) onto `st[0]`.
   - Emit `st[0]` (little-endian `u64`), followed by the reversed `u32` word buffer,
     followed by the uncoded 32-byte block tail (`block[block_len - 32..]`).
   - If the resulting coded payload size is `>= block_len` (and not forced coded),
     restore the pre-block model snapshot and emit a raw block (`flags | 1`) instead.

### 8.3 Distance Decomposition & Length Ladder Encoding

- **Distance decomposition (`1 <= dist <= 2^28`):**
  - `u = dist - 1`. If `u < 256`: `cmd = 0`, `d1 = u >> 4`, `d2 = u & 15`, no bypass.
  - Otherwise let `q = u >> 4` (`q >= 16`), `kk = floor(log2(q))` (`kk >= 4`),
    `cmd = kk / 4` (`1..=6`), `d1 = ((kk & 3) << 2) | ((q >> (kk - 2)) - 4)`,
    `bval = q & ((1 << (kk - 2)) - 1)` (`kk - 2` bypass bits), and `d2 = u & 15`.
    This satisfies `dist = ((4 + (d1 & 3)) << (kk + 2)) + (bval << 4) + d2 + 1` identically.
- **Length ladder (`v in 0..=330`):**
  - `v <= 9`: `s1 = v`
  - `10..=25`: `s1 = 10`, `esc10 = v - 10`
  - `26..=73`: `s1 = (v - 26) / 16 + 11`, `rung2 = (v - 26) % 16`
  - `74..=329`: `s1 = 14`, `esc14 = (v - 74) / 16`, `rung2 = (v - 74) % 16`
  - `v == 330`: `s1 = 15`

### 8.4 `pbzm` Container Encoding

Write the 12-byte header (`"pbzm"` + `chunk_size` as `u64_be`). Split input into slices
of `chunk_size` bytes (default 8 MiB); for each slice, encode with LZRAVEN, and if the
compressed output is strictly smaller than the raw slice, emit `(unc_len, comp_len, comp)`,
otherwise store raw `(unc_len, unc_len, raw_slice)`.
