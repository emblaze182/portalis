/*
 * SHA-256, HMAC-SHA-256 and HKDF on the P4's SHA hardware.
 *
 * The context keeps the hardware state between calls, so it can be copied
 * (the TLS transcript hash needs running copies) and many contexts can be
 * open at once. The hardware is held only while blocks are processed.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DC_SHA256_LEN 32

typedef struct {
    uint32_t state[8];      /* hardware digest state */
    uint8_t buf[64];
    uint32_t buf_len;
    uint64_t total;
    bool started;
} dc_sha256_t;

void dc_sha256_init(dc_sha256_t *c);
void dc_sha256_update(dc_sha256_t *c, const void *data, size_t len);
void dc_sha256_final(dc_sha256_t *c, uint8_t out[DC_SHA256_LEN]);
void dc_sha256(const void *data, size_t len, uint8_t out[DC_SHA256_LEN]);

typedef struct {
    dc_sha256_t inner;
    dc_sha256_t outer;
} dc_hmac_sha256_t;

void dc_hmac_sha256_init(dc_hmac_sha256_t *h, const uint8_t *key, size_t key_len);
void dc_hmac_sha256_update(dc_hmac_sha256_t *h, const void *data, size_t len);
void dc_hmac_sha256_final(dc_hmac_sha256_t *h, uint8_t out[DC_SHA256_LEN]);
void dc_hmac_sha256(const uint8_t *key, size_t key_len, const void *data, size_t len,
                    uint8_t out[DC_SHA256_LEN]);

/* RFC 5869 */
void dc_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                     uint8_t prk[DC_SHA256_LEN]);
/* `out_len` up to 255 * 32. Returns 0, or -1 if too long. */
int dc_hkdf_expand(const uint8_t prk[DC_SHA256_LEN], const uint8_t *info, size_t info_len,
                   uint8_t *out, size_t out_len);

/* RFC 8446 7.1 HKDF-Expand-Label, with the "tls13 " prefix. */
int dc_hkdf_expand_label(const uint8_t secret[DC_SHA256_LEN], const char *label,
                         const uint8_t *context, size_t context_len,
                         uint8_t *out, size_t out_len);

/* Compare in constant time. Returns true if equal. */
bool dc_equal(const void *a, const void *b, size_t len);

#ifdef __cplusplus
}
#endif
