/* The firmware's SHA-256 and P-256 calls (dc_sha256.h, dc_p256.h) done with
 * OpenSSL, for the host tests of components/tls13/x509.c. On the board they
 * run on the P4's hardware. */
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <string.h>
#include "dc_p256.h"
#include "dc_sha256.h"

/* The context keeps an EVP_MD_CTX pointer in its state words. */
static EVP_MD_CTX *ctx_of(dc_sha256_t *c)
{
    EVP_MD_CTX *m;
    memcpy(&m, c->state, sizeof(m));
    return m;
}

void dc_sha256_init(dc_sha256_t *c)
{
    memset(c, 0, sizeof(*c));
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_DigestInit_ex(m, EVP_sha256(), NULL);
    memcpy(c->state, &m, sizeof(m));
}

void dc_sha256_update(dc_sha256_t *c, const void *data, size_t len)
{
    EVP_DigestUpdate(ctx_of(c), data, len);
}

void dc_sha256_final(dc_sha256_t *c, uint8_t out[DC_SHA256_LEN])
{
    EVP_MD_CTX *m = ctx_of(c);
    unsigned n = 0;
    EVP_DigestFinal_ex(m, out, &n);
    EVP_MD_CTX_free(m);
}

void dc_sha256(const void *data, size_t len, uint8_t out[DC_SHA256_LEN])
{
    dc_sha256_t c;
    dc_sha256_init(&c);
    dc_sha256_update(&c, data, len);
    dc_sha256_final(&c, out);
}

static EC_KEY *key_priv(const uint8_t priv[DC_P256_LEN])
{
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP *g = EC_KEY_get0_group(k);
    BIGNUM *d = BN_bin2bn(priv, DC_P256_LEN, NULL);
    EC_POINT *p = EC_POINT_new(g);
    EC_POINT_mul(g, p, d, NULL, NULL, NULL);
    EC_KEY_set_private_key(k, d);
    EC_KEY_set_public_key(k, p);
    EC_POINT_free(p);
    BN_free(d);
    return k;
}

static EC_KEY *key_pub(const uint8_t pub[DC_P256_PUB_LEN])
{
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP *g = EC_KEY_get0_group(k);
    EC_POINT *p = EC_POINT_new(g);
    if (EC_POINT_oct2point(g, p, pub, DC_P256_PUB_LEN, NULL) != 1 || EC_KEY_set_public_key(k, p) != 1) {
        EC_KEY_free(k);
        k = NULL;
    }
    EC_POINT_free(p);
    return k;
}

int dc_p256_public(const uint8_t priv[DC_P256_LEN], uint8_t pub[DC_P256_PUB_LEN])
{
    EC_KEY *k = key_priv(priv);
    size_t n = EC_POINT_point2oct(EC_KEY_get0_group(k), EC_KEY_get0_public_key(k), POINT_CONVERSION_UNCOMPRESSED,
                                  pub, DC_P256_PUB_LEN, NULL);
    EC_KEY_free(k);
    return n == DC_P256_PUB_LEN ? 0 : -1;
}

int dc_p256_keygen(uint8_t priv[DC_P256_LEN], uint8_t pub[DC_P256_PUB_LEN])
{
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(k);
    BN_bn2binpad(EC_KEY_get0_private_key(k), priv, DC_P256_LEN);
    EC_KEY_free(k);
    return dc_p256_public(priv, pub);
}

int dc_p256_sign(const uint8_t priv[DC_P256_LEN], const uint8_t hash[32], uint8_t r[DC_P256_LEN], uint8_t s[DC_P256_LEN])
{
    EC_KEY *k = key_priv(priv);
    ECDSA_SIG *sig = ECDSA_do_sign(hash, 32, k);
    EC_KEY_free(k);
    if (!sig) return -1;
    BN_bn2binpad(ECDSA_SIG_get0_r(sig), r, DC_P256_LEN);
    BN_bn2binpad(ECDSA_SIG_get0_s(sig), s, DC_P256_LEN);
    ECDSA_SIG_free(sig);
    return 0;
}

int dc_p256_verify(const uint8_t pub[DC_P256_PUB_LEN], const uint8_t hash[32], const uint8_t r[DC_P256_LEN],
                   const uint8_t s[DC_P256_LEN])
{
    EC_KEY *k = key_pub(pub);
    if (!k) return -1;
    ECDSA_SIG *sig = ECDSA_SIG_new();
    ECDSA_SIG_set0(sig, BN_bin2bn(r, DC_P256_LEN, NULL), BN_bin2bn(s, DC_P256_LEN, NULL));
    int ok = ECDSA_do_verify(hash, 32, sig, k);
    ECDSA_SIG_free(sig);
    EC_KEY_free(k);
    return ok == 1 ? 0 : -1;
}
