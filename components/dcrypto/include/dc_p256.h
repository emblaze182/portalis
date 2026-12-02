/*
 * NIST P-256 on the P4's ECC and ECDSA hardware, with keys in RAM (no eFuse).
 *
 * - Key generation and ECDHE: constant-time point multiplication (ECC).
 * - ECDSA signing: k*G, then r*d, z+r*d and k^-1*(z+r*d) mod n, all with the
 *   ECC peripheral's modular operations.
 * - ECDSA verification: the ECDSA peripheral, with the public key given.
 *
 * All values at this interface are big-endian, as on the wire: scalars and
 * coordinates 32 bytes, public keys uncompressed (0x04 || X || Y, 65 bytes).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DC_P256_LEN      32
#define DC_P256_PUB_LEN  65

/* New key pair from the hardware RNG. Returns 0 on success. */
int dc_p256_keygen(uint8_t priv[DC_P256_LEN], uint8_t pub[DC_P256_PUB_LEN]);

/* Public key of `priv`. Returns 0, or -1 if `priv` is not in [1, n-1]. */
int dc_p256_public(const uint8_t priv[DC_P256_LEN], uint8_t pub[DC_P256_PUB_LEN]);

/* True if `pub` is an uncompressed point on the curve. */
bool dc_p256_check_public(const uint8_t pub[DC_P256_PUB_LEN]);

/* ECDH: X coordinate of priv * peer. Checks the peer's point first. */
int dc_p256_ecdh(const uint8_t priv[DC_P256_LEN], const uint8_t peer[DC_P256_PUB_LEN],
                 uint8_t shared_x[DC_P256_LEN]);

/* ECDSA over a SHA-256 hash, with a fresh random k. */
int dc_p256_sign(const uint8_t priv[DC_P256_LEN], const uint8_t hash[32],
                 uint8_t r[DC_P256_LEN], uint8_t s[DC_P256_LEN]);

/* ECDSA with a given k: only for known-answer tests. */
int dc_p256_sign_with_k(const uint8_t priv[DC_P256_LEN], const uint8_t hash[32],
                        const uint8_t k[DC_P256_LEN],
                        uint8_t r[DC_P256_LEN], uint8_t s[DC_P256_LEN]);

/* Returns 0 if the signature is valid. */
int dc_p256_verify(const uint8_t pub[DC_P256_PUB_LEN], const uint8_t hash[32],
                   const uint8_t r[DC_P256_LEN], const uint8_t s[DC_P256_LEN]);

#ifdef __cplusplus
}
#endif
