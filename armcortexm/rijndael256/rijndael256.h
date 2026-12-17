/*
 * Rijndael-256 implementation by Runqing Xu et al. (2026).
 * Based on Alexandre Adomnicai's Cortex-M AES implementation (2020).
 *
 * SPDX-License-Identifier: MIT
 * See LICENSE for copyright and license information.
 */

#ifndef CORTEXM_RIJNDAEL256_H
#define CORTEXM_RIJNDAEL256_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Rijndael with a 256-bit block, 14 rounds and a 128-, 192- or 256-bit key.
 * All buffers require 4-byte alignment. Input and output may be identical.
 * Keep the expanded key separate from both data buffers. The two schedule
 * formats are specific to their respective encryption functions.
 * Regenerate single-block schedules from the original key when switching
 * to this version. K0 and the odd keys have a different encoding.
 */
#define RIJNDAEL256_BLOCK_BYTES 32
#define RIJNDAEL256_RKEY_WORDS 120
#define RIJNDAEL256_X4_BYTES 128
#define RIJNDAEL256_X4_RKEY_WORDS 480

/* One 32-byte block. Link rijndael256.s. */
void rijndael256_keyschedule_128(uint32_t rkeys[120], const uint8_t key[16]);
void rijndael256_keyschedule_192(uint32_t rkeys[120], const uint8_t key[24]);
void rijndael256_keyschedule_256(uint32_t rkeys[120], const uint8_t key[32]);
void rijndael256_encrypt(uint8_t out[32], const uint32_t rkeys[120], const uint8_t in[32]);

/* Four consecutive 32-byte blocks under one key. Link rijndael256_x4.s. */
void rijndael256_keyschedule_128_x4(uint32_t rkeys[480], const uint8_t key[16]);
void rijndael256_keyschedule_192_x4(uint32_t rkeys[480], const uint8_t key[24]);
void rijndael256_keyschedule_256_x4(uint32_t rkeys[480], const uint8_t key[32]);
void rijndael256_encrypt_x4(uint8_t out[128], const uint32_t rkeys[480], const uint8_t in[128]);

#ifdef __cplusplus
}
#endif

#endif
