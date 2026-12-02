/*
 * Known-answer tests for dcrypto, run on the device. Vectors from FIPS 180-2,
 * RFC 4231, RFC 5869, the GCM specification (test case 4), RFC 9001 A.2,
 * RFC 6979 A.2.5 and NIST CAVS (ECC CDH, first vector).
 */
#include <stdio.h>
#include <string.h>
#include "dc_aes.h"
#include "dc_p256.h"
#include "dc_selftest.h"
#include "dc_sha256.h"
#include "esp_log.h"
#include "esp_timer.h"

static const char *TAG = "dcrypto";

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Hex string to bytes; returns the byte count. */
static size_t unhex(const char *s, uint8_t *out)
{
    size_t n = 0;
    while (s[0] && s[1]) {
        out[n++] = (uint8_t)(hexval(s[0]) << 4 | hexval(s[1]));
        s += 2;
    }
    return n;
}

static int s_fail, s_total;

static void check(const char *name, bool ok)
{
    s_total++;
    if (!ok) {
        s_fail++;
        ESP_LOGE(TAG, "FAIL %s", name);
    } else {
        ESP_LOGI(TAG, "ok   %s", name);
    }
}

static bool eq_hex(const uint8_t *got, const char *hex)
{
    uint8_t want[128];
    size_t n = unhex(hex, want);
    return memcmp(got, want, n) == 0;
}

static void test_sha(void)
{
    uint8_t d[32];
    dc_sha256("abc", 3, d);
    check("SHA-256 abc", eq_hex(d, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    dc_sha256(m, strlen(m), d);
    check("SHA-256 448 bit", eq_hex(d, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

    /* one million 'a', fed in odd-sized pieces to exercise buffering */
    static uint8_t a[1000];
    memset(a, 'a', sizeof(a));
    dc_sha256_t c;
    dc_sha256_init(&c);
    size_t left = 1000000;
    for (size_t piece = 1; left; piece = piece % 993 + 7) {   /* 1..999 */
        size_t n = piece < left ? piece : left;
        dc_sha256_update(&c, a, n);
        left -= n;
    }
    dc_sha256_final(&c, d);
    check("SHA-256 1M a", eq_hex(d, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));

    /* a copied context continues independently (transcript hashes) */
    dc_sha256_t x, y;
    dc_sha256_init(&x);
    dc_sha256_update(&x, "ab", 2);
    y = x;
    dc_sha256_update(&x, "c", 1);
    dc_sha256_final(&x, d);
    uint8_t e[32];
    dc_sha256_update(&y, "c", 1);
    dc_sha256_final(&y, e);
    check("SHA-256 copy", memcmp(d, e, 32) == 0 &&
                          eq_hex(d, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
}

static void test_hmac_hkdf(void)
{
    uint8_t d[32];
    const char *data = "what do ya want for nothing?";
    dc_hmac_sha256((const uint8_t *)"Jefe", 4, data, strlen(data), d);
    check("HMAC RFC 4231 #2", eq_hex(d, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));

    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42];
    memset(ikm, 0x0b, sizeof(ikm));
    for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    dc_hkdf_extract(salt, sizeof(salt), ikm, sizeof(ikm), prk);
    check("HKDF RFC 5869 #1 PRK", eq_hex(prk, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
    dc_hkdf_expand(prk, info, sizeof(info), okm, sizeof(okm));
    check("HKDF RFC 5869 #1 OKM", eq_hex(okm,
          "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));

    /* RFC 9001 A.1: client initial secret from the version 1 salt */
    uint8_t qsalt[20], dcid[8], initial[32], client[32], key[16];
    unhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a", qsalt);
    unhex("8394c8f03e515708", dcid);
    dc_hkdf_extract(qsalt, sizeof(qsalt), dcid, sizeof(dcid), initial);
    dc_hkdf_expand_label(initial, "client in", NULL, 0, client, sizeof(client));
    check("QUIC client_initial_secret", eq_hex(client,
          "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"));
    dc_hkdf_expand_label(client, "quic key", NULL, 0, key, sizeof(key));
    check("QUIC client key", eq_hex(key, "1f369613dd76d5467730efcbe3b1a22d"));
}

static void test_aes(void)
{
    uint8_t key[16], iv[12], pt[60], aad[20], ct[60], tag[16], back[60];
    unhex("feffe9928665731c6d6a8f9467308308", key);
    unhex("cafebabefacedbaddecaf888", iv);
    unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", pt);
    unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad);

    dc_aes128_gcm_t g;
    dc_aes128_gcm_init(&g, key);
    int r = dc_aes128_gcm_seal(&g, iv, aad, sizeof(aad), pt, sizeof(pt), ct, tag);
    check("AES-GCM seal", r == 0 &&
          eq_hex(ct, "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                     "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091") &&
          eq_hex(tag, "5bc94fbc3221a5db94fae95ae7121a47"));
    r = dc_aes128_gcm_open(&g, iv, aad, sizeof(aad), ct, sizeof(ct), tag, back);
    check("AES-GCM open", r == 0 && memcmp(back, pt, sizeof(pt)) == 0);
    tag[0] ^= 1;
    r = dc_aes128_gcm_open(&g, iv, aad, sizeof(aad), ct, sizeof(ct), tag, back);
    check("AES-GCM rejects bad tag", r != 0);
    dc_aes128_gcm_free(&g);

    uint8_t hp[16], sample[16], mask[16];
    unhex("9f50449e04a0e810283a1e9933adedd2", hp);
    unhex("d1b1c98dd7689fb8ec11d242b123dc9b", sample);
    dc_aes128_ecb_t e;
    dc_aes128_ecb_init(&e, hp);
    dc_aes128_ecb_encrypt(&e, sample, mask);
    dc_aes128_ecb_free(&e);
    check("AES-ECB QUIC header mask", eq_hex(mask, "437b9aec36"));
}

static void test_p256(void)
{
    uint8_t d[32], pub[65], hash[32], k[32], r[32], s[32];
    unhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", d);
    check("P-256 public key", dc_p256_public(d, pub) == 0 && pub[0] == 4 &&
          eq_hex(pub + 1, "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
                          "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"));
    check("P-256 public on curve", dc_p256_check_public(pub));

    dc_sha256("sample", 6, hash);
    unhex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60", k);
    int ret = dc_p256_sign_with_k(d, hash, k, r, s);
    check("ECDSA RFC 6979 r", ret == 0 &&
          eq_hex(r, "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"));
    check("ECDSA RFC 6979 s",
          eq_hex(s, "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"));    check("ECDSA verify known", dc_p256_verify(pub, hash, r, s) == 0);
    hash[5] ^= 1;
    check("ECDSA verify rejects", dc_p256_verify(pub, hash, r, s) != 0);
    hash[5] ^= 1;

    check("ECDSA sign random", dc_p256_sign(d, hash, r, s) == 0 && dc_p256_verify(pub, hash, r, s) == 0);

    uint8_t peer[65], z[32];
    peer[0] = 4;
    unhex("700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287"
          "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac", peer + 1);
    unhex("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534", d);
    check("ECDH CAVS #0", dc_p256_ecdh(d, peer, z) == 0 &&
          eq_hex(z, "46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b"));
    peer[64] ^= 1;
    check("ECDH rejects off-curve point", dc_p256_ecdh(d, peer, z) != 0 && !dc_p256_check_public(peer));

    uint8_t a[32], ap[65], b[32], bp[65], za[32], zb[32];
    check("ECDH both ways", dc_p256_keygen(a, ap) == 0 && dc_p256_keygen(b, bp) == 0 &&
          dc_p256_ecdh(a, bp, za) == 0 && dc_p256_ecdh(b, ap, zb) == 0 && memcmp(za, zb, 32) == 0);
}

static void timings(char *out, size_t out_len)
{
    uint8_t d[32], pub[65], peer_d[32], peer[65], z[32], hash[32], r[32], s[32];
    dc_p256_keygen(d, pub);
    dc_p256_keygen(peer_d, peer);
    dc_sha256("x", 1, hash);

    int64_t t0 = esp_timer_get_time();
    for (int i = 0; i < 10; i++) dc_p256_keygen(d, pub);
    int64_t t1 = esp_timer_get_time();
    for (int i = 0; i < 10; i++) dc_p256_ecdh(d, peer, z);
    int64_t t2 = esp_timer_get_time();
    for (int i = 0; i < 10; i++) dc_p256_sign(d, hash, r, s);
    int64_t t3 = esp_timer_get_time();
    for (int i = 0; i < 10; i++) dc_p256_verify(pub, hash, r, s);
    int64_t t4 = esp_timer_get_time();

    uint8_t key[16] = { 1 }, iv[12] = { 2 }, buf[1200], tag[16];
    dc_aes128_gcm_t g;
    dc_aes128_gcm_init(&g, key);
    int64_t t5 = esp_timer_get_time();
    for (int i = 0; i < 100; i++) dc_aes128_gcm_seal(&g, iv, buf, 20, buf, 100, buf, tag);
    int64_t t6 = esp_timer_get_time();
    for (int i = 0; i < 100; i++) dc_aes128_gcm_seal(&g, iv, buf, 20, buf, 1200, buf, tag);
    int64_t t7 = esp_timer_get_time();
    dc_aes128_gcm_free(&g);
    static uint8_t big[16384];
    int64_t t8 = esp_timer_get_time();
    dc_sha256(big, sizeof(big), hash);
    int64_t t9 = esp_timer_get_time();

    snprintf(out, out_len,
             "keygen %.2f ecdh %.2f sign %.2f verify %.2f ms | gcm 100B %lld 1200B %lld us | sha %.1f MB/s",
             (t1 - t0) / 10000.0, (t2 - t1) / 10000.0, (t3 - t2) / 10000.0, (t4 - t3) / 10000.0,
             (long long)((t6 - t5) / 100), (long long)((t7 - t6) / 100),
             sizeof(big) / (double)(t9 - t8));
}

int dc_selftest_run(char *summary, size_t summary_len)
{
    s_fail = s_total = 0;
    test_sha();
    test_hmac_hkdf();
    test_aes();
    test_p256();
    char times[160];
    timings(times, sizeof(times));
    ESP_LOGI(TAG, "%d/%d passed; %s", s_total - s_fail, s_total, times);
    if (summary) {
        snprintf(summary, summary_len, "CRYPTO %d/%d ok", s_total - s_fail, s_total);
    }
    return s_fail;
}
