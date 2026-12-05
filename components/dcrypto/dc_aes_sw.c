/*
 * AES-128 (FIPS-197) and GCM (NIST SP 800-38D) in software. AES with four
 * 1 KB round tables; GHASH four bits at a time with a table of 16
 * multiples of H per key. Every table is computed from its definition at
 * the first use, none typed in.
 */
#include <string.h>
#include "dc_aes_sw.h"

static uint8_t sbox[256];
static uint32_t te0[256], te1[256], te2[256], te3[256];
static uint16_t rem4[16];          /* GHASH: the 4 bits shifted out, folded back */
static volatile int ready;

static uint8_t xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1B : 0)); }
static uint8_t rotl8(uint8_t x, int n) { return (uint8_t)((x << n) | (x >> (8 - n))); }
static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static uint64_t get64(const uint8_t *p) { return ((uint64_t)get32(p) << 32) | get32(p + 4); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)(v >> 32)); put32(p + 4, (uint32_t)v); }

void dc_aes_sw_prepare(void)
{
    if (ready) return;
    /* The S-box: the inverse in GF(2^8), walked with the generator 3 (p)
     * and its inverse (q), then the affine map. */
    uint8_t p = 1, q = 1;
    do {
        p = (uint8_t)(p ^ xt(p));
        q ^= (uint8_t)(q << 1);
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        if (q & 0x80) q ^= 0x09;
        sbox[p] = (uint8_t)(q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63);
    } while (p != 1);
    sbox[0] = 0x63;
    /* A round's SubBytes and MixColumns for one byte, by its row. */
    for (int i = 0; i < 256; i++) {
        uint8_t s = sbox[i], s2 = xt(s), s3 = (uint8_t)(s2 ^ s);
        uint32_t w = ((uint32_t)s2 << 24) | ((uint32_t)s << 16) | ((uint32_t)s << 8) | s3;
        te0[i] = w;
        te1[i] = ror32(w, 8);
        te2[i] = ror32(w, 16);
        te3[i] = ror32(w, 24);
    }
    /* GHASH multiplies by x four times at once: what the four shifts of
     * the low bits r give back, reduced by x^128 + x^7 + x^2 + x + 1
     * (0xE1 at the top in GCM's reflected bit order). */
    for (int r = 0; r < 16; r++) {
        uint64_t zh = 0, zl = (uint64_t)r;
        for (int i = 0; i < 4; i++) {
            uint64_t out = zl & 1;
            zl = (zl >> 1) | (zh << 63);
            zh >>= 1;
            if (out) zh ^= 0xE1ULL << 56;
        }
        rem4[r] = (uint16_t)(zh >> 48);
    }
    ready = 1;
}

void dc_aes_sw_init(dc_aes_sw_t *k, const uint8_t key[16])
{
    dc_aes_sw_prepare();
    uint32_t *rk = k->rk;
    for (int i = 0; i < 4; i++) rk[i] = get32(key + 4 * i);
    uint8_t rcon = 1;
    for (int i = 4; i < 44; i++) {
        uint32_t t = rk[i - 1];
        if (i % 4 == 0) {
            t = (t << 8) | (t >> 24);
            t = ((uint32_t)sbox[t >> 24] << 24) | ((uint32_t)sbox[(t >> 16) & 0xFF] << 16) |
                ((uint32_t)sbox[(t >> 8) & 0xFF] << 8) | sbox[t & 0xFF];
            t ^= (uint32_t)rcon << 24;
            rcon = xt(rcon);
        }
        rk[i] = rk[i - 4] ^ t;
    }
}

void dc_aes_sw_block(const dc_aes_sw_t *k, const uint8_t in[16], uint8_t out[16])
{
    const uint32_t *rk = k->rk;
    uint32_t s0 = get32(in) ^ rk[0], s1 = get32(in + 4) ^ rk[1];
    uint32_t s2 = get32(in + 8) ^ rk[2], s3 = get32(in + 12) ^ rk[3];
    for (int r = 1; r < 10; r++) {
        rk += 4;
        uint32_t t0 = te0[s0 >> 24] ^ te1[(s1 >> 16) & 0xFF] ^ te2[(s2 >> 8) & 0xFF] ^ te3[s3 & 0xFF] ^ rk[0];
        uint32_t t1 = te0[s1 >> 24] ^ te1[(s2 >> 16) & 0xFF] ^ te2[(s3 >> 8) & 0xFF] ^ te3[s0 & 0xFF] ^ rk[1];
        uint32_t t2 = te0[s2 >> 24] ^ te1[(s3 >> 16) & 0xFF] ^ te2[(s0 >> 8) & 0xFF] ^ te3[s1 & 0xFF] ^ rk[2];
        uint32_t t3 = te0[s3 >> 24] ^ te1[(s0 >> 16) & 0xFF] ^ te2[(s1 >> 8) & 0xFF] ^ te3[s2 & 0xFF] ^ rk[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    rk += 4;
#define LAST(a, b, c, d) (((uint32_t)sbox[(a) >> 24] << 24) | ((uint32_t)sbox[((b) >> 16) & 0xFF] << 16) | \
                          ((uint32_t)sbox[((c) >> 8) & 0xFF] << 8) | sbox[(d) & 0xFF])
    put32(out, LAST(s0, s1, s2, s3) ^ rk[0]);
    put32(out + 4, LAST(s1, s2, s3, s0) ^ rk[1]);
    put32(out + 8, LAST(s2, s3, s0, s1) ^ rk[2]);
    put32(out + 12, LAST(s3, s0, s1, s2) ^ rk[3]);
#undef LAST
}

/* --- GCM ------------------------------------------------------------------ */

void dc_gcm_sw_init(dc_gcm_sw_t *g, const uint8_t key[16])
{
    dc_aes_sw_init(&g->aes, key);
    uint8_t h[16] = { 0 };
    dc_aes_sw_block(&g->aes, h, h);
    /* Index 8 (the nibble's first bit) is H; 4, 2, 1 are H times x, x^2,
     * x^3; the others their sums. */
    uint64_t vh = get64(h), vl = get64(h + 8);
    g->hh[8] = vh;
    g->hl[8] = vl;
    for (int i = 4; i > 0; i >>= 1) {
        uint64_t out = vl & 1;
        vl = (vh << 63) | (vl >> 1);
        vh = (vh >> 1) ^ (out ? 0xE1ULL << 56 : 0);
        g->hh[i] = vh;
        g->hl[i] = vl;
    }
    g->hh[0] = g->hl[0] = 0;
    for (int i = 2; i <= 8; i <<= 1) {
        for (int j = 1; j < i; j++) {
            g->hh[i + j] = g->hh[i] ^ g->hh[j];
            g->hl[i + j] = g->hl[i] ^ g->hl[j];
        }
    }
}

/* x = x * H, from the last nibble to the first (Horner, x^4 a step). */
static void mult_h(const dc_gcm_sw_t *g, uint8_t x[16])
{
    uint8_t n = x[15] & 0x0F;
    uint64_t zh = g->hh[n], zl = g->hl[n];
    for (int i = 15; i >= 0; i--) {
        uint8_t lo = x[i] & 0x0F, hi = x[i] >> 4, r;
        if (i != 15) {
            r = zl & 0x0F;
            zl = (zh << 60) | (zl >> 4);
            zh = (zh >> 4) ^ ((uint64_t)rem4[r] << 48);
            zh ^= g->hh[lo];
            zl ^= g->hl[lo];
        }
        r = zl & 0x0F;
        zl = (zh << 60) | (zl >> 4);
        zh = (zh >> 4) ^ ((uint64_t)rem4[r] << 48);
        zh ^= g->hh[hi];
        zl ^= g->hl[hi];
    }
    put64(x, zh);
    put64(x + 8, zl);
}

static void hash(const dc_gcm_sw_t *g, uint8_t x[16], const uint8_t *d, size_t n)
{
    while (n) {
        size_t k = n < 16 ? n : 16;
        for (size_t i = 0; i < k; i++) x[i] ^= d[i];
        mult_h(g, x);
        d += k;
        n -= k;
    }
}

static void finish(const dc_gcm_sw_t *g, uint8_t x[16], const uint8_t j0[16],
                   size_t aad_len, size_t len, uint8_t tag[16])
{
    uint8_t b[16];
    put64(b, (uint64_t)aad_len * 8);
    put64(b + 8, (uint64_t)len * 8);
    hash(g, x, b, 16);
    dc_aes_sw_block(&g->aes, j0, b);
    for (int i = 0; i < 16; i++) tag[i] = x[i] ^ b[i];
}

static void start(const uint8_t iv[12], uint8_t j0[16])
{
    memcpy(j0, iv, 12);
    j0[12] = j0[13] = j0[14] = 0;
    j0[15] = 1;
}

static void inc32(uint8_t c[16])
{
    for (int i = 15; i >= 12 && ++c[i] == 0; i--) {}
}

void dc_gcm_sw_seal(const dc_gcm_sw_t *g, const uint8_t iv[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16])
{
    uint8_t j0[16], ctr[16], ks[16], x[16] = { 0 };
    start(iv, j0);
    memcpy(ctr, j0, 16);
    hash(g, x, aad, aad_len);
    for (size_t off = 0; off < len; off += 16) {
        size_t n = len - off < 16 ? len - off : 16;
        inc32(ctr);
        dc_aes_sw_block(&g->aes, ctr, ks);
        for (size_t i = 0; i < n; i++) ct[off + i] = pt[off + i] ^ ks[i];
        hash(g, x, ct + off, n);
    }
    finish(g, x, j0, aad_len, len, tag);
}

int dc_gcm_sw_open(const dc_gcm_sw_t *g, const uint8_t iv[12],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *ct, size_t len, const uint8_t tag[16], uint8_t *pt)
{
    uint8_t j0[16], ctr[16], ks[16], x[16] = { 0 }, want[16];
    start(iv, j0);
    memcpy(ctr, j0, 16);
    hash(g, x, aad, aad_len);
    for (size_t off = 0; off < len; off += 16) {
        size_t n = len - off < 16 ? len - off : 16;
        hash(g, x, ct + off, n);                        /* before pt may overwrite it */
        inc32(ctr);
        dc_aes_sw_block(&g->aes, ctr, ks);
        for (size_t i = 0; i < n; i++) pt[off + i] = ct[off + i] ^ ks[i];
    }
    finish(g, x, j0, aad_len, len, want);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(want[i] ^ tag[i]);
    if (diff) {
        if (len) memset(pt, 0, len);
        return -1;
    }
    return 0;
}
