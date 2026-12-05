/* The software AES-128 and GCM (components/dcrypto/dc_aes_sw.c): the
 * published vectors, then random cases against OpenSSL, the sizes and the
 * in-place use QUIC makes of it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include "dc_aes_sw.h"

static int checks, failed;

#define CHECK(cond, ...) do { checks++; if (!(cond)) { failed++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                              printf(__VA_ARGS__); printf("\n"); } } while (0)

static size_t unhex(const char *h, uint8_t *out)
{
    size_t n = 0;
    for (; h[0] && h[1]; h += 2) {
        unsigned v;
        sscanf(h, "%2x", &v);
        out[n++] = (uint8_t)v;
    }
    return n;
}

/* FIPS-197 appendix C.1. */
static void aes_block(void)
{
    uint8_t key[16], in[16], want[16], out[16];
    unhex("000102030405060708090a0b0c0d0e0f", key);
    unhex("00112233445566778899aabbccddeeff", in);
    unhex("69c4e0d86a7b0430d8cdb78070b4c55a", want);
    dc_aes_sw_t k;
    dc_aes_sw_init(&k, key);
    dc_aes_sw_block(&k, in, out);
    CHECK(memcmp(out, want, 16) == 0, "FIPS-197 C.1");
}

/* The GCM specification's test cases 1 to 4 (AES-128). */
static void gcm_vectors(void)
{
    static const struct { const char *k, *iv, *p, *a, *c, *t; } v[] = {
        { "00000000000000000000000000000000", "000000000000000000000000", "", "", "",
          "58e2fccefa7e3061367f1d57a4e7455a" },
        { "00000000000000000000000000000000", "000000000000000000000000",
          "00000000000000000000000000000000", "", "0388dace60b6a392f328c2b971b2fe78",
          "ab6e47d42cec13bdf53a67b21257bddf" },
        { "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525"
          "b16aedf5aa0de657ba637b391aafd255", "",
          "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa05"
          "1ba30b396a0aac973d58e091473f5985", "4d5c2af327cd64a62cf35abd2ba6fab4" },
        { "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525"
          "b16aedf5aa0de657ba637b39", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
          "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa05"
          "1ba30b396a0aac973d58e091", "5bc94fbc3221a5db94fae95ae7121a47" },
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint8_t k[16], iv[12], p[64], a[32], c[64], t[16], out[64], tag[16], back[64];
        unhex(v[i].k, k);
        unhex(v[i].iv, iv);
        size_t pl = unhex(v[i].p, p), al = unhex(v[i].a, a);
        unhex(v[i].c, c);
        unhex(v[i].t, t);
        dc_gcm_sw_t g;
        dc_gcm_sw_init(&g, k);
        dc_gcm_sw_seal(&g, iv, a, al, p, pl, out, tag);
        CHECK(memcmp(out, c, pl) == 0, "test case %zu: ciphertext", i + 1);
        CHECK(memcmp(tag, t, 16) == 0, "test case %zu: tag", i + 1);
        CHECK(dc_gcm_sw_open(&g, iv, a, al, c, pl, t, back) == 0 && memcmp(back, p, pl) == 0,
              "test case %zu: opened", i + 1);
    }
}

static void openssl_seal(const uint8_t key[16], const uint8_t iv[12], const uint8_t *a, size_t al,
                         const uint8_t *p, size_t pl, uint8_t *c, uint8_t tag[16])
{
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int n;
    EVP_EncryptInit_ex(x, EVP_aes_128_gcm(), NULL, key, iv);
    if (al) EVP_EncryptUpdate(x, NULL, &n, a, (int)al);
    if (pl) EVP_EncryptUpdate(x, c, &n, p, (int)pl);
    EVP_EncryptFinal_ex(x, c + pl, &n);
    EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(x);
}

/* Random keys, IVs and lengths as QUIC and TLS use them (headers up to 64
 * bytes, packets up to 1452), against OpenSSL. */
static void against_openssl(void)
{
    srand(1);
    static uint8_t p[1600], a[80], c[1600], c2[1600], back[1600];
    int bad_ct = 0, bad_tag = 0, bad_open = 0, bad_reject = 0, bad_inplace = 0;
    for (int round = 0; round < 3000; round++) {
        uint8_t key[16], iv[12], tag[16], tag2[16];
        for (int i = 0; i < 16; i++) key[i] = (uint8_t)rand();
        for (int i = 0; i < 12; i++) iv[i] = (uint8_t)rand();
        size_t pl = round < 1500 ? (size_t)round : (size_t)(rand() % 1453);
        size_t al = (size_t)(rand() % 65);
        for (size_t i = 0; i < pl; i++) p[i] = (uint8_t)rand();
        for (size_t i = 0; i < al; i++) a[i] = (uint8_t)rand();
        dc_gcm_sw_t g;
        dc_gcm_sw_init(&g, key);
        dc_gcm_sw_seal(&g, iv, a, al, p, pl, c, tag);
        openssl_seal(key, iv, a, al, p, pl, c2, tag2);
        bad_ct += memcmp(c, c2, pl) != 0;
        bad_tag += memcmp(tag, tag2, 16) != 0;
        bad_open += dc_gcm_sw_open(&g, iv, a, al, c, pl, tag, back) != 0 || memcmp(back, p, pl) != 0;
        if (pl) {
            c[rand() % pl] ^= (uint8_t)(1 + rand() % 255);
            bad_reject += dc_gcm_sw_open(&g, iv, a, al, c, pl, tag, back) == 0;
        }
        tag[rand() % 16] ^= 0x80;
        bad_reject += dc_gcm_sw_open(&g, iv, a, al, c2, pl, tag, back) == 0;
        /* In place, as QUIC seals and opens a packet. */
        memcpy(back, p, pl);
        dc_gcm_sw_seal(&g, iv, a, al, back, pl, back, tag);
        bad_inplace += memcmp(back, c2, pl) != 0 || memcmp(tag, tag2, 16) != 0;
        bad_inplace += dc_gcm_sw_open(&g, iv, a, al, back, pl, tag, back) != 0 || memcmp(back, p, pl) != 0;
    }
    CHECK(bad_ct == 0, "ciphertext differs from OpenSSL in %d of 3000", bad_ct);
    CHECK(bad_tag == 0, "tag differs from OpenSSL in %d of 3000", bad_tag);
    CHECK(bad_open == 0, "%d of 3000 not opened", bad_open);
    CHECK(bad_reject == 0, "%d altered packets taken", bad_reject);
    CHECK(bad_inplace == 0, "in place wrong in %d", bad_inplace);
}

/* One block, as QUIC's header protection uses it, against OpenSSL's ECB. */
static void block_against_openssl(void)
{
    int bad = 0;
    for (int round = 0; round < 2000; round++) {
        uint8_t key[16], in[16], out[16], want[16];
        for (int i = 0; i < 16; i++) key[i] = (uint8_t)rand();
        for (int i = 0; i < 16; i++) in[i] = (uint8_t)rand();
        dc_aes_sw_t k;
        dc_aes_sw_init(&k, key);
        dc_aes_sw_block(&k, in, out);
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        int n;
        EVP_EncryptInit_ex(x, EVP_aes_128_ecb(), NULL, key, NULL);
        EVP_CIPHER_CTX_set_padding(x, 0);
        EVP_EncryptUpdate(x, want, &n, in, 16);
        EVP_CIPHER_CTX_free(x);
        bad += memcmp(out, want, 16) != 0;
    }
    CHECK(bad == 0, "AES block differs from OpenSSL in %d of 2000", bad);
}

int main(void)
{
    aes_block();
    gcm_vectors();
    against_openssl();
    block_against_openssl();
    printf("aes: %d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
