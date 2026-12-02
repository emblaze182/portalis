#include <string.h>
#include "dc_sha256.h"
#include "hal/sha_hal.h"
#include "sha/sha_core.h"

/* Run whole 64-byte blocks through the SHA engine, resuming from c->state. */
static void process_blocks(dc_sha256_t *c, const uint8_t *data, size_t blocks)
{
    uint32_t aligned[16];
    esp_sha_acquire_hardware();
    esp_sha_set_mode(SHA2_256);
    if (c->started) {
        esp_sha_write_digest_state(SHA2_256, c->state);
    }
    for (size_t i = 0; i < blocks; i++) {
        const uint8_t *b = data + 64 * i;
        if (((uintptr_t)b & 3) != 0) {
            memcpy(aligned, b, 64);
            b = (const uint8_t *)aligned;
        }
        esp_sha_block(SHA2_256, b, !c->started);
        c->started = true;
    }
    sha_hal_wait_idle();
    esp_sha_read_digest_state(SHA2_256, c->state);
    esp_sha_release_hardware();
}

void dc_sha256_init(dc_sha256_t *c)
{
    memset(c, 0, sizeof(*c));
}

void dc_sha256_update(dc_sha256_t *c, const void *data, size_t len)
{
    const uint8_t *p = data;
    c->total += len;
    if (c->buf_len) {
        size_t take = 64 - c->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(c->buf + c->buf_len, p, take);
        c->buf_len += take;
        p += take;
        len -= take;
        if (c->buf_len < 64) {
            return;
        }
        process_blocks(c, c->buf, 1);
        c->buf_len = 0;
    }
    size_t blocks = len / 64;
    if (blocks) {
        process_blocks(c, p, blocks);
        p += blocks * 64;
        len -= blocks * 64;
    }
    if (len) {
        memcpy(c->buf, p, len);
        c->buf_len = len;
    }
}

void dc_sha256_final(dc_sha256_t *c, uint8_t out[DC_SHA256_LEN])
{
    uint64_t bits = c->total * 8;
    uint8_t pad[72] = { 0x80 };
    size_t pad_len = (c->buf_len < 56) ? (56 - c->buf_len) : (120 - c->buf_len);
    for (int i = 0; i < 8; i++) {
        pad[pad_len + i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    uint64_t total = c->total;
    dc_sha256_update(c, pad, pad_len + 8);
    c->total = total;
    /* The engine's digest state, as read, is the digest in output order. */
    memcpy(out, c->state, DC_SHA256_LEN);
}

void dc_sha256(const void *data, size_t len, uint8_t out[DC_SHA256_LEN])
{
    dc_sha256_t c;
    dc_sha256_init(&c);
    dc_sha256_update(&c, data, len);
    dc_sha256_final(&c, out);
}

/* --- HMAC -------------------------------------------------------------- */

void dc_hmac_sha256_init(dc_hmac_sha256_t *h, const uint8_t *key, size_t key_len)
{
    uint8_t k[64] = { 0 };
    if (key_len > 64) {
        dc_sha256(key, key_len, k);
    } else {
        memcpy(k, key, key_len);
    }
    uint8_t pad[64];
    for (int i = 0; i < 64; i++) {
        pad[i] = k[i] ^ 0x36;
    }
    dc_sha256_init(&h->inner);
    dc_sha256_update(&h->inner, pad, 64);
    for (int i = 0; i < 64; i++) {
        pad[i] = k[i] ^ 0x5c;
    }
    dc_sha256_init(&h->outer);
    dc_sha256_update(&h->outer, pad, 64);
    memset(k, 0, sizeof(k));
    memset(pad, 0, sizeof(pad));
}

void dc_hmac_sha256_update(dc_hmac_sha256_t *h, const void *data, size_t len)
{
    dc_sha256_update(&h->inner, data, len);
}

void dc_hmac_sha256_final(dc_hmac_sha256_t *h, uint8_t out[DC_SHA256_LEN])
{
    uint8_t inner[DC_SHA256_LEN];
    dc_sha256_final(&h->inner, inner);
    dc_sha256_update(&h->outer, inner, sizeof(inner));
    dc_sha256_final(&h->outer, out);
}

void dc_hmac_sha256(const uint8_t *key, size_t key_len, const void *data, size_t len,
                    uint8_t out[DC_SHA256_LEN])
{
    dc_hmac_sha256_t h;
    dc_hmac_sha256_init(&h, key, key_len);
    dc_hmac_sha256_update(&h, data, len);
    dc_hmac_sha256_final(&h, out);
}

/* --- HKDF -------------------------------------------------------------- */

void dc_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                     uint8_t prk[DC_SHA256_LEN])
{
    static const uint8_t zeros[DC_SHA256_LEN] = { 0 };
    if (!salt || salt_len == 0) {
        salt = zeros;
        salt_len = sizeof(zeros);
    }
    dc_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

int dc_hkdf_expand(const uint8_t prk[DC_SHA256_LEN], const uint8_t *info, size_t info_len,
                   uint8_t *out, size_t out_len)
{
    if (out_len > 255 * DC_SHA256_LEN) {
        return -1;
    }
    /* T(i) = HMAC(PRK, T(i-1) | info | i); the keyed start is reused. */
    dc_hmac_sha256_t base;
    dc_hmac_sha256_init(&base, prk, DC_SHA256_LEN);
    uint8_t t[DC_SHA256_LEN];
    size_t t_len = 0, done = 0;
    for (uint8_t i = 1; done < out_len; i++) {
        dc_hmac_sha256_t h = base;
        dc_hmac_sha256_update(&h, t, t_len);
        dc_hmac_sha256_update(&h, info, info_len);
        dc_hmac_sha256_update(&h, &i, 1);
        dc_hmac_sha256_final(&h, t);
        t_len = DC_SHA256_LEN;
        size_t n = out_len - done < DC_SHA256_LEN ? out_len - done : DC_SHA256_LEN;
        memcpy(out + done, t, n);
        done += n;
    }
    memset(t, 0, sizeof(t));
    return 0;
}

int dc_hkdf_expand_label(const uint8_t secret[DC_SHA256_LEN], const char *label,
                         const uint8_t *context, size_t context_len,
                         uint8_t *out, size_t out_len)
{
    /* struct { uint16 length; opaque label<7..255>; opaque context<0..255>; } */
    uint8_t info[2 + 1 + 255 + 1 + 255];
    size_t label_len = strlen(label);
    if (6 + label_len > 255 || context_len > 255 || out_len > 0xFFFF) {
        return -1;
    }
    size_t o = 0;
    info[o++] = (uint8_t)(out_len >> 8);
    info[o++] = (uint8_t)out_len;
    info[o++] = (uint8_t)(6 + label_len);
    memcpy(info + o, "tls13 ", 6);
    o += 6;
    memcpy(info + o, label, label_len);
    o += label_len;
    info[o++] = (uint8_t)context_len;
    if (context_len) {
        memcpy(info + o, context, context_len);
        o += context_len;
    }
    return dc_hkdf_expand(secret, info, o, out, out_len);
}

bool dc_equal(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *x = a, *y = b;
    uint8_t d = 0;
    for (size_t i = 0; i < len; i++) {
        d |= x[i] ^ y[i];
    }
    return d == 0;
}
