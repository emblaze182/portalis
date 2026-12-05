/*
 * AES-128 on the P4's AES hardware: GCM for packet protection (TLS 1.3 and
 * QUIC, RFC 9001 5.3) and single-block ECB for QUIC header protection (5.4).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "aes/esp_aes.h"
#include "aes/esp_aes_gcm.h"
#if __has_include("sdkconfig.h")
#include "sdkconfig.h"
#endif
#if CONFIG_APP_AES_TEST
#include "dc_aes_sw.h"              /* the AES test: both engines (dc_aes_test.h) */
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define DC_AES128_KEY_LEN 16
#define DC_GCM_IV_LEN     12
#define DC_GCM_TAG_LEN    16

/* The context lives in internal RAM, wherever the owner is. */
typedef struct {
    esp_gcm_context *gcm;
#if CONFIG_APP_AES_TEST
    dc_gcm_sw_t *sw;
#endif
} dc_aes128_gcm_t;

int dc_aes128_gcm_init(dc_aes128_gcm_t *c, const uint8_t key[DC_AES128_KEY_LEN]);
void dc_aes128_gcm_free(dc_aes128_gcm_t *c);

/* ct may equal pt. Returns 0 on success. */
int dc_aes128_gcm_seal(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t len, uint8_t *ct,
                       uint8_t tag[DC_GCM_TAG_LEN]);

/* pt must not overlap ct. Returns 0 if authentic, -1 otherwise. */
int dc_aes128_gcm_open(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t len, const uint8_t tag[DC_GCM_TAG_LEN],
                       uint8_t *pt);

typedef struct {
    esp_aes_context aes;
#if CONFIG_APP_AES_TEST
    dc_aes_sw_t sw;
#endif
} dc_aes128_ecb_t;

int dc_aes128_ecb_init(dc_aes128_ecb_t *c, const uint8_t key[DC_AES128_KEY_LEN]);
void dc_aes128_ecb_free(dc_aes128_ecb_t *c);
int dc_aes128_ecb_encrypt(dc_aes128_ecb_t *c, const uint8_t in[16], uint8_t out[16]);

#ifdef __cplusplus
}
#endif
