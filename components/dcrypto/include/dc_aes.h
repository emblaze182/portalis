/*
 * AES-128 for packet protection: GCM (TLS 1.3 and QUIC, RFC 9001 5.3) and
 * one block for QUIC's header protection (5.4). In software (dc_aes_sw.c),
 * not on the P4's AES unit (see dc_aes.c).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "dc_aes_sw.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DC_AES128_KEY_LEN 16
#define DC_GCM_IV_LEN     12
#define DC_GCM_TAG_LEN    16

/* The expanded key and its GHASH table live in internal RAM, wherever the
 * owner is. */
typedef struct {
    dc_gcm_sw_t *gcm;
} dc_aes128_gcm_t;

int dc_aes128_gcm_init(dc_aes128_gcm_t *c, const uint8_t key[DC_AES128_KEY_LEN]);
void dc_aes128_gcm_free(dc_aes128_gcm_t *c);

/* ct may equal pt. Returns 0 on success. */
int dc_aes128_gcm_seal(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t len, uint8_t *ct,
                       uint8_t tag[DC_GCM_TAG_LEN]);

/* pt may equal ct. Returns 0 if authentic; otherwise -1, pt zeroed. */
int dc_aes128_gcm_open(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t len, const uint8_t tag[DC_GCM_TAG_LEN],
                       uint8_t *pt);

/* A plain value: may be copied. */
typedef struct {
    dc_aes_sw_t aes;
} dc_aes128_ecb_t;

int dc_aes128_ecb_init(dc_aes128_ecb_t *c, const uint8_t key[DC_AES128_KEY_LEN]);
void dc_aes128_ecb_free(dc_aes128_ecb_t *c);
int dc_aes128_ecb_encrypt(dc_aes128_ecb_t *c, const uint8_t in[16], uint8_t out[16]);

#ifdef __cplusplus
}
#endif
