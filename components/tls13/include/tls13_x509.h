/*
 * Minimal X.509 for the fixed profile: ECDSA P-256 keys, ecdsa-with-SHA256
 * signatures, one issuer that signs leaves directly.
 * Also writes the PKCS#10 request a device sends to be provisioned.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint8_t *tbs;          /* tbsCertificate, whole TLV: what the issuer signed */
    size_t tbs_len;
    const uint8_t *issuer;       /* Name, whole TLV */
    size_t issuer_len;
    const uint8_t *subject;
    size_t subject_len;
    int64_t not_before;          /* seconds since 1970, UTC */
    int64_t not_after;
    uint8_t pub[65];             /* 0x04 || X || Y */
    uint8_t sig_r[32];
    uint8_t sig_s[32];
    const uint8_t *san;          /* GeneralNames contents, or NULL */
    size_t san_len;
    bool is_ca;
    char cn[96];                 /* subject CN, "" if none */
} x509_cert_t;

/* Parse a DER certificate of the profile. Returns 0 or -1. Points into `der`. */
int x509_parse(const uint8_t *der, size_t len, x509_cert_t *cert);

/* True if `cert` was signed by `issuer` (names and signature). */
bool x509_signed_by(const x509_cert_t *cert, const x509_cert_t *issuer);

/* True if `name` is one of the certificate's DNS names (exact, no wildcards). */
bool x509_has_dns_name(const x509_cert_t *cert, const char *name);

/* True if the certificate is valid at `now_s` (seconds since 1970). With
 * `floor_only`, `now_s` is a time the clock is known to be past, not the
 * time itself: only the end is checked against it. */
bool x509_valid_at(const x509_cert_t *cert, int64_t now_s, bool floor_only);

/* ECDSA signature: DER Ecdsa-Sig-Value <-> 32-byte r and s. */
int x509_ecdsa_sig_decode(const uint8_t *der, size_t len, uint8_t r[32], uint8_t s[32]);
size_t x509_ecdsa_sig_encode(const uint8_t r[32], const uint8_t s[32], uint8_t *out, size_t cap);

/* PKCS#10 request with subject CN = `cn`, signed by `priv`. Returns its length or 0. */
size_t x509_make_csr(const char *cn, const uint8_t priv[32], const uint8_t pub[65],
                     uint8_t *out, size_t cap);

/* Longest DER ECDSA signature: SEQUENCE of two 33-byte INTEGERs. */
#define X509_SIG_DER_MAX 72

/* The signed renewal request, version 1, as daphnis's issuer reads it:
 * 0x01, `now_s` (u64), then the current certificate, the PKCS#10 request
 * and the signature, each after a u16 length (all big-endian). Signed with
 * `key`, the current certificate's key, over SHA-256 of `label`
 * ("<network>-renewal-1", not sent) and every byte up to the end of the
 * request. Returns the length, or 0 (too long for `cap`, or signing failed). */
size_t x509_renewal_envelope(const char *label, uint64_t now_s, const uint8_t *cert, size_t cert_len,
                             const uint8_t *csr, size_t csr_len, const uint8_t key[32],
                             uint8_t *out, size_t cap);

#ifdef __cplusplus
}
#endif
