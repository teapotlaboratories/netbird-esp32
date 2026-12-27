// SPDX-License-Identifier: Apache-2.0
// ChaCha20-Poly1305 (RFC 8439) with WireGuard's 64-bit nonce, written for 32-bit cores with a
// 32x32->64 multiplier: 32-bit words throughout, Poly1305 in four 32-bit limbs.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Encrypts len bytes and writes len + 16 (tag) bytes to dst. dst may be src. */
void nbl_aead_encrypt(uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *ad, size_t ad_len,
                      uint64_t nonce, const uint8_t key[32]);
/** len includes the 16-byte tag. Writes len - 16 bytes to dst (may be src) only if the tag is
 *  right; returns whether it is. */
bool nbl_aead_decrypt(uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *ad, size_t ad_len,
                      uint64_t nonce, const uint8_t key[32]);
