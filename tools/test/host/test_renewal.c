/* The signed renewal request from
 * components/tls13/x509.c, read back here as the issuer reads it: the
 * layout taken apart from the spec's table, the signature checked with
 * OpenSSL over the label and the signed bytes, and the PKCS#10 request
 * checked with OpenSSL too. */
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dc_p256.h"
#include "tls13_x509.h"

static int checks, failed;

#define CHECK(cond, ...) do { checks++; if (!(cond)) { failed++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                              printf(__VA_ARGS__); printf("\n"); } } while (0)

static const char LABEL[] = "relay-net-renewal-1";      /* the default network */

static unsigned get16(const uint8_t *p) { return (unsigned)p[0] << 8 | p[1]; }

/* The issuer's format and signature checks (spec, "What the issuer checks"
 * 1 and 5). Returns NULL or the reason. */
static const char *issuer_check(const uint8_t *env, size_t len, const uint8_t pub[65], uint64_t *time,
                                const uint8_t **cert, size_t *cert_len, const uint8_t **csr, size_t *csr_len)
{
    if (len < 15 || env[0] != 0x01) return "format";
    uint64_t t = 0;
    for (int i = 0; i < 8; i++) t = t << 8 | env[1 + i];
    size_t c = get16(env + 9);
    if (11 + c + 2 > len) return "format";
    size_t r = get16(env + 11 + c);
    if (13 + c + r + 2 > len) return "format";
    size_t s = get16(env + 13 + c + r);
    if (15 + c + r + s != len) return "format";
    *time = t;
    *cert = env + 11;
    *cert_len = c;
    *csr = env + 13 + c;
    *csr_len = r;

    uint8_t hash[32];
    SHA256_CTX h;
    SHA256_Init(&h);
    SHA256_Update(&h, LABEL, strlen(LABEL));
    SHA256_Update(&h, env, 13 + c + r);
    SHA256_Final(hash, &h);
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT *p = EC_POINT_new(EC_KEY_get0_group(k));
    EC_POINT_oct2point(EC_KEY_get0_group(k), p, pub, 65, NULL);
    EC_KEY_set_public_key(k, p);
    int ok = ECDSA_verify(0, hash, 32, env + 15 + c + r, (int)s, k);   /* takes DER, strictly */
    EC_POINT_free(p);
    EC_KEY_free(k);
    return ok == 1 ? NULL : "signature";
}

/* The PKCS#10 request verifies with its own key, has the CN and the key. */
static int csr_ok(const uint8_t *der, size_t len, const char *cn, const uint8_t pub[65])
{
    const unsigned char *p = der;
    X509_REQ *req = d2i_X509_REQ(NULL, &p, (long)len);
    if (!req || p != der + len) return 0;
    EVP_PKEY *k = X509_REQ_get_pubkey(req);
    int ok = k && X509_REQ_verify(req, k) == 1;
    char name[128] = "";
    X509_NAME_get_text_by_NID(X509_REQ_get_subject_name(req), NID_commonName, name, sizeof(name));
    ok = ok && strcmp(name, cn) == 0;
    unsigned char *q = NULL;
    size_t n = k ? EVP_PKEY_get1_encoded_public_key(k, &q) : 0;
    ok = ok && n == 65 && memcmp(q, pub, 65) == 0;
    OPENSSL_free(q);
    EVP_PKEY_free(k);
    X509_REQ_free(req);
    return ok;
}

int main(void)
{
    const char *cn = "xx/test/doorbell-0123456789ab";
    uint8_t cur_key[32], cur_pub[65], new_key[32], new_pub[65];
    uint8_t cert[1024], csr[600], env[1800];
    int sig_lens[80] = { 0 };

    for (int round = 0; round < 300; round++) {
        dc_p256_keygen(cur_key, cur_pub);
        dc_p256_keygen(new_key, new_pub);
        size_t cert_len = 300 + (size_t)(rand() % 724);          /* stands for the current certificate */
        for (size_t i = 0; i < cert_len; i++) cert[i] = (uint8_t)rand();
        size_t csr_len = x509_make_csr(cn, new_key, new_pub, csr, sizeof(csr));
        CHECK(csr_len > 0, "no request made");
        CHECK(csr_ok(csr, csr_len, cn, new_pub), "round %d: the PKCS#10 request does not verify in OpenSSL", round);

        uint64_t now = 1796059952ull + (uint64_t)round;
        size_t n = x509_renewal_envelope(LABEL, now, cert, cert_len, csr, csr_len, cur_key, env, sizeof(env));
        CHECK(n > 0, "round %d: no envelope (certificate %zu B)", round, cert_len);
        if (!n) continue;
        uint64_t t;
        const uint8_t *c, *r;
        size_t cl, rl;
        const char *why = issuer_check(env, n, cur_pub, &t, &c, &cl, &r, &rl);
        CHECK(why == NULL, "round %d: issuer refuses: %s", round, why);
        CHECK(t == now, "round %d: time %llu, not %llu", round, (unsigned long long)t, (unsigned long long)now);
        CHECK(cl == cert_len && memcmp(c, cert, cl) == 0, "round %d: certificate not as given", round);
        CHECK(rl == csr_len && memcmp(r, csr, rl) == 0, "round %d: request not as given", round);
        size_t sl = n - 15 - cl - rl;
        CHECK(sl >= 8 && sl <= X509_SIG_DER_MAX, "round %d: signature %zu B", round, sl);
        if (sl < 80) sig_lens[sl]++;

        /* Signed by another key, or a byte changed anywhere signed: refused. */
        CHECK(issuer_check(env, n, new_pub, &t, &c, &cl, &r, &rl) != NULL, "round %d: verifies with the new key", round);
        size_t at = (size_t)rand() % (13 + cert_len + csr_len);
        if (at != 9 && at != 10 && at != 11 + cert_len && at != 12 + cert_len) {   /* lengths: format instead */
            env[at] ^= 0x01;
            CHECK(issuer_check(env, n, cur_pub, &t, &c, &cl, &r, &rl) != NULL,
                  "round %d: byte %zu changed and still verifies", round, at);
            env[at] ^= 0x01;
        }
        /* Exactly the room needed is enough only for the longest signature. */
        CHECK(x509_renewal_envelope(LABEL, now, cert, cert_len, csr, csr_len, cur_key, env,
                                    15 + cert_len + csr_len + X509_SIG_DER_MAX) > 0, "round %d: exact room refused", round);
        CHECK(x509_renewal_envelope(LABEL, now, cert, cert_len, csr, csr_len, cur_key, env,
                                    15 + cert_len + csr_len + X509_SIG_DER_MAX - 1) == 0, "round %d: too little room taken", round);
    }
    /* The longest certificate (CERT_MAX) and request still fit APP_IDENTITY_RENEWAL_MAX. */
    CHECK(x509_renewal_envelope(LABEL, 1, cert, 1024, csr, 600, cur_key, env, 1800) > 0, "1024 + 600 B do not fit 1800 B");
    CHECK(x509_renewal_envelope(LABEL, 1, cert, 0, csr, 600, cur_key, env, sizeof(env)) == 0, "empty certificate taken");
    CHECK(x509_renewal_envelope(LABEL, 1, cert, 100, csr, 0, cur_key, env, sizeof(env)) == 0, "empty request taken");

    /* The fixed time bytes, big-endian. */
    size_t csr_len = x509_make_csr(cn, new_key, new_pub, csr, sizeof(csr));
    size_t n = x509_renewal_envelope(LABEL, 0x0102030405060708ull, cert, 3, csr, csr_len, cur_key, env, sizeof(env));
    static const uint8_t head[] = { 0x01, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x03 };
    CHECK(n > 0 && memcmp(env, head, sizeof(head)) == 0, "header not as in the spec");

    printf("signature lengths seen:");
    for (int i = 0; i < 80; i++) if (sig_lens[i]) printf(" %d B x%d", i, sig_lens[i]);
    printf("\nrenewal: %d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
