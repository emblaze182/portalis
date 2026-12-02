/*
 * Crypto for the fuzz build, in place of the P4's hardware (dc_aes.c,
 * dc_p256.c and the SHA engine under dc_sha256.c).
 *
 * SHA-256 is real (software), so dc_sha256.c, HMAC and HKDF run as on the
 * board. Everything that would stop random input at the door is opened up,
 * so the fuzzer reaches the code behind it:
 *   - AES-GCM "decrypts" by copying and takes any tag; sealing copies;
 *   - header protection masks with zeros, so packet numbers stand in clear;
 *   - every P-256 point is good and every signature valid;
 *   - dc_equal() says equal (the server's Finished is always right).
 * Never link this into firmware: it is for finding memory and logic faults
 * in what reads the network, not for checking the crypto itself.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "dc_aes.h"
#include "dc_p256.h"
#include "dc_sha256.h"
#include "esp_random.h"
#include "hal/sha_hal.h"
#include "sha/sha_core.h"

int64_t fz_now_us = 1000000;

uint32_t esp_random(void) { return 0x5A5A5A5Au; }
void esp_fill_random(void *buf, size_t len) { memset(buf, 0x5A, len); }

/* --- the SHA engine in software ---------------------------------------- */

static uint32_t H[8];

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

void sha_hal_wait_idle(void) {}
void esp_sha_acquire_hardware(void) {}
void esp_sha_release_hardware(void) {}
void esp_sha_set_mode(int mode) { (void)mode; }

/* The engine's state, as dc_sha256.c keeps it, is the digest in output
 * order: H[0] big-endian first. */
void esp_sha_write_digest_state(int mode, void *state)
{
    (void)mode;
    const uint8_t *b = state;
    for (int i = 0; i < 8; i++) {
        H[i] = (uint32_t)b[4 * i] << 24 | (uint32_t)b[4 * i + 1] << 16 | (uint32_t)b[4 * i + 2] << 8 | b[4 * i + 3];
    }
}

void esp_sha_read_digest_state(int mode, void *state)
{
    (void)mode;
    uint8_t *b = state;
    for (int i = 0; i < 8; i++) {
        b[4 * i] = (uint8_t)(H[i] >> 24);
        b[4 * i + 1] = (uint8_t)(H[i] >> 16);
        b[4 * i + 2] = (uint8_t)(H[i] >> 8);
        b[4 * i + 3] = (uint8_t)H[i];
    }
}

void esp_sha_block(int mode, const void *block, bool first)
{
    (void)mode;
    static const uint32_t IV[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    if (first) memcpy(H, IV, sizeof(H));
    const uint8_t *p = block;
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
}

/* dc_sha256.c is built with -Ddc_equal=dc_equal_real. */
bool dc_equal(const void *a, const void *b, size_t len)
{
    (void)a; (void)b; (void)len;
    return true;
}

/* --- AES, opened up ---------------------------------------------------- */

int dc_aes128_gcm_init(dc_aes128_gcm_t *c, const uint8_t key[DC_AES128_KEY_LEN])
{
    (void)key;
    c->gcm = malloc(sizeof(esp_gcm_context));      /* so a leaked context shows */
    return c->gcm ? 0 : -1;
}

void dc_aes128_gcm_free(dc_aes128_gcm_t *c)
{
    free(c->gcm);
    c->gcm = NULL;
}

int dc_aes128_gcm_seal(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN], const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[DC_GCM_TAG_LEN])
{
    (void)iv; (void)aad; (void)aad_len;
    if (!c->gcm) return -1;
    memmove(ct, pt, len);
    memset(tag, 0, DC_GCM_TAG_LEN);
    return 0;
}

int dc_aes128_gcm_open(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN], const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t len, const uint8_t tag[DC_GCM_TAG_LEN], uint8_t *pt)
{
    (void)iv; (void)aad; (void)aad_len; (void)tag;
    if (!c->gcm) return -1;
    memmove(pt, ct, len);
    return 0;
}

int dc_aes128_ecb_init(dc_aes128_ecb_t *c, const uint8_t key[DC_AES128_KEY_LEN])
{
    (void)key;
    memset(c, 0, sizeof(*c));
    return 0;
}

void dc_aes128_ecb_free(dc_aes128_ecb_t *c) { (void)c; }

int dc_aes128_ecb_encrypt(dc_aes128_ecb_t *c, const uint8_t in[16], uint8_t out[16])
{
    (void)c; (void)in;
    memset(out, 0, 16);                            /* header protection off */
    return 0;
}

/* --- P-256, opened up -------------------------------------------------- */

int dc_p256_keygen(uint8_t priv[DC_P256_LEN], uint8_t pub[DC_P256_PUB_LEN])
{
    memset(priv, 0x33, DC_P256_LEN);
    pub[0] = 0x04;
    memset(pub + 1, 0x44, DC_P256_PUB_LEN - 1);
    return 0;
}

int dc_p256_public(const uint8_t priv[DC_P256_LEN], uint8_t pub[DC_P256_PUB_LEN])
{
    (void)priv;
    pub[0] = 0x04;
    memset(pub + 1, 0x44, DC_P256_PUB_LEN - 1);
    return 0;
}

bool dc_p256_check_public(const uint8_t pub[DC_P256_PUB_LEN]) { (void)pub; return true; }

int dc_p256_ecdh(const uint8_t priv[DC_P256_LEN], const uint8_t peer[DC_P256_PUB_LEN], uint8_t shared_x[DC_P256_LEN])
{
    (void)priv; (void)peer;
    memset(shared_x, 0x55, DC_P256_LEN);
    return 0;
}

int dc_p256_sign(const uint8_t priv[DC_P256_LEN], const uint8_t hash[32], uint8_t r[DC_P256_LEN], uint8_t s[DC_P256_LEN])
{
    (void)priv; (void)hash;
    memset(r, 0x11, DC_P256_LEN);
    memset(s, 0x22, DC_P256_LEN);
    return 0;
}

int dc_p256_sign_with_k(const uint8_t priv[DC_P256_LEN], const uint8_t hash[32], const uint8_t k[DC_P256_LEN],
                        uint8_t r[DC_P256_LEN], uint8_t s[DC_P256_LEN])
{
    (void)k;
    return dc_p256_sign(priv, hash, r, s);
}

int dc_p256_verify(const uint8_t pub[DC_P256_PUB_LEN], const uint8_t hash[32], const uint8_t r[DC_P256_LEN],
                   const uint8_t s[DC_P256_LEN])
{
    (void)pub; (void)hash; (void)r; (void)s;
    return 0;
}
