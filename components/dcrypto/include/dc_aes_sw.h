/*
 * AES-128 and GCM in software (FIPS-197, NIST SP 800-38D), beside the P4's
 * AES hardware: a fallback to it, and the check of its results. Plain C,
 * no ESP-IDF, so the host tests build it as it is.
 *
 * Table-based: its time depends on the data through the caches, as table
 * AES does; the hardware's does not.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The tables, built once (about 5 KB). Call before the first use when
 * more than one task may come first; the other calls build them too. */
void dc_aes_sw_prepare(void);

/* An expanded AES-128 key: a plain value, may be copied. */
typedef struct {
    uint32_t rk[44];
} dc_aes_sw_t;

void dc_aes_sw_init(dc_aes_sw_t *k, const uint8_t key[16]);
void dc_aes_sw_block(const dc_aes_sw_t *k, const uint8_t in[16], uint8_t out[16]);

/* AES-128-GCM with 96-bit IVs and 16-byte tags. */
typedef struct {
    dc_aes_sw_t aes;
    uint64_t hh[16], hl[16];      /* the multiples of H, for 4 bits at a time */
} dc_gcm_sw_t;

void dc_gcm_sw_init(dc_gcm_sw_t *g, const uint8_t key[16]);

/* ct may equal pt. */
void dc_gcm_sw_seal(const dc_gcm_sw_t *g, const uint8_t iv[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16]);

/* pt may equal ct. Returns 0 if authentic; otherwise -1 and pt zeroed. */
int dc_gcm_sw_open(const dc_gcm_sw_t *g, const uint8_t iv[12],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *ct, size_t len, const uint8_t tag[16], uint8_t *pt);

#ifdef __cplusplus
}
#endif
