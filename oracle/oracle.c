/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Clean-room black-box oracle wrapper around Apple's public <compression.h>
 * API for COMPRESSION_LZRAVEN (0xD05).
 *
 * This file uses ONLY Apple's documented public C API in <compression.h>.
 * It performs zero binary inspection or introspection.
 */

#include <compression.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef COMPRESSION_LZRAVEN
#define COMPRESSION_LZRAVEN ((compression_algorithm)0xD05)
#endif

size_t lzraven_oracle_encode_scratch_size(void) {
    return compression_encode_scratch_buffer_size(COMPRESSION_LZRAVEN);
}

size_t lzraven_oracle_decode_scratch_size(void) {
    return compression_decode_scratch_buffer_size(COMPRESSION_LZRAVEN);
}

size_t lzraven_oracle_encode(
    uint8_t *dst,
    size_t dst_cap,
    const uint8_t *src,
    size_t src_len
) {
    return compression_encode_buffer(
        dst, dst_cap, src, src_len, NULL, COMPRESSION_LZRAVEN
    );
}

size_t lzraven_oracle_decode(
    uint8_t *dst,
    size_t dst_cap,
    const uint8_t *src,
    size_t src_len
) {
    return compression_decode_buffer(
        dst, dst_cap, src, src_len, NULL, COMPRESSION_LZRAVEN
    );
}
