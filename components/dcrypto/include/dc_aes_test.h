/*
 * The AES test (CONFIG_APP_AES_TEST, main/app_aes_test.c): which engine
 * carries the traffic, what each costs, and the hardware calls watched.
 * Not in a normal build.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "dc_aes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t n;
    uint64_t bytes, us;
} dc_aes_count_t;

typedef struct {
    dc_aes_count_t seal, open, ecb;
} dc_aes_stats_t;

/* The traffic's engine: true the software, false the hardware. */
extern volatile bool dc_aes_software;

/* The counts since the last call, [0] the hardware, [1] the software. */
void dc_aes_stats_take(dc_aes_stats_t out[2]);

/* Logs each hardware call that has been inside for more than limit_us
 * (once a call); returns how many are. */
int dc_aes_watch_report(int64_t limit_us);

/* For the stress test: on the engine asked for, outside the counts. */
int dc_aes_test_seal(dc_aes128_gcm_t *c, bool hw, const uint8_t iv[DC_GCM_IV_LEN],
                     const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t len,
                     uint8_t *ct, uint8_t tag[DC_GCM_TAG_LEN]);
int dc_aes_test_open(dc_aes128_gcm_t *c, bool hw, const uint8_t iv[DC_GCM_IV_LEN],
                     const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t len,
                     const uint8_t tag[DC_GCM_TAG_LEN], uint8_t *pt);
int dc_aes_test_ecb(dc_aes128_ecb_t *c, bool hw, const uint8_t in[16], uint8_t out[16]);

#ifdef __cplusplus
}
#endif
