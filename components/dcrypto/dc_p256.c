#include <string.h>
#include "dc_p256.h"
#include "esp_crypto_lock.h"
#include "esp_crypto_periph_clk.h"
#include "esp_random.h"
#include "hal/ecc_hal.h"
#include "hal/ecc_ll.h"
#include "hal/ecdsa_hal.h"
#include "hal/ecdsa_ll.h"
#include "soc/soc_caps.h"

#define L DC_P256_LEN

/* Curve constants, big-endian. */
static const uint8_t P256_N[L] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
};
static const uint8_t P256_GX[L] = {
    0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
    0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
};
static const uint8_t P256_GY[L] = {
    0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
    0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
};

/* --- big-endian helpers ----------------------------------------------- */

static void rev(uint8_t *dst, const uint8_t *src)
{
    for (int i = 0; i < L; i++) {
        dst[i] = src[L - 1 - i];
    }
}

static int cmp(const uint8_t *a, const uint8_t *b)
{
    for (int i = 0; i < L; i++) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

static void sub_n(uint8_t *a)   /* a -= n, assumes a >= n */
{
    int borrow = 0;
    for (int i = L - 1; i >= 0; i--) {
        int d = a[i] - P256_N[i] - borrow;
        borrow = d < 0;
        a[i] = (uint8_t)d;
    }
}

static bool is_zero(const uint8_t *a)
{
    uint8_t x = 0;
    for (int i = 0; i < L; i++) {
        x |= a[i];
    }
    return x == 0;
}

static bool scalar_ok(const uint8_t *k)   /* 1 <= k <= n-1 */
{
    return !is_zero(k) && cmp(k, P256_N) < 0;
}

/* --- ECC peripheral ---------------------------------------------------- */

static void ecc_acquire(void)
{
    esp_crypto_ecc_lock_acquire();
    esp_crypto_ecc_enable_periph_clk(true);
}

static void ecc_release(void)
{
    esp_crypto_ecc_enable_periph_clk(false);
    esp_crypto_ecc_lock_release();
}

static void ecc_run(void)
{
    ecc_hal_start_calc();
    while (!ecc_hal_is_calc_finished()) {
    }
}

/* R = k * P, little-endian. Returns 0, or -1 if P is not on the curve. */
static int hw_point_mul(const uint8_t *k, const uint8_t *px, const uint8_t *py,
                        uint8_t *rx, uint8_t *ry, bool verify)
{
    ecc_acquire();
    ecc_hal_write_mul_param(k, px, py, L);
    ecc_hal_set_mode(verify ? ECC_MODE_VERIFY_THEN_POINT_MUL : ECC_MODE_POINT_MUL);
    ecc_hal_enable_constant_time_point_mul(true);
    ecc_run();
    int ret = ecc_hal_read_mul_result(rx, ry, L);
    ecc_release();
    return ret;
}

/* r = a (op) b mod n, little-endian. */
static void hw_mod_n(ecc_mode_t mode, const uint8_t *a, const uint8_t *b, uint8_t *r)
{
    ecc_acquire();
    ecc_hal_write_mod_op_param(a, b, L);
    ecc_hal_set_mode(mode);
    ecc_hal_set_mod_base(ECC_MOD_N);
    ecc_run();
    ecc_hal_read_mod_op_result(r, L);
    ecc_release();
}

/*
 * r = k^-1 * y mod n, little-endian.
 *
 * Measured on the P4 (ESP-IDF 6.1.1), the inverse-multiply mode computes
 * PY = PY^-1 * PX, not K^-1 * PY as the HAL comment says (it uses K as
 * scratch for the exponent n-2). So y goes into PX and k into PY.
 * The result is read from PY directly: the
 * HAL's ecc_hal_read_mod_op_result() compares the raw work-mode field (11)
 * with the enum value ECC_MODE_INVERSE_MUL (1) and returns without reading.
 * MOD_ADD and MOD_MUL only work because their enum values happen to equal
 * their register values.
 */
static void hw_inverse_mul_n(const uint8_t *k, const uint8_t *y, uint8_t *r)
{
    ecc_acquire();
    ecc_hal_write_mod_op_param(y, k, L);
    ecc_hal_set_mode(ECC_MODE_INVERSE_MUL);
    ecc_hal_set_mod_base(ECC_MOD_N);
    ecc_run();
    ecc_ll_read_param(ECC_PARAM_PY, r, L);
    ecc_release();
}

/* --- public ------------------------------------------------------------ */

static void random_scalar(uint8_t k[L])
{
    do {
        esp_fill_random(k, L);
    } while (!scalar_ok(k));
}

int dc_p256_public(const uint8_t priv[L], uint8_t pub[DC_P256_PUB_LEN])
{
    if (!scalar_ok(priv)) {
        return -1;
    }
    uint8_t k[L], gx[L], gy[L], rx[L], ry[L];
    rev(k, priv);
    rev(gx, P256_GX);
    rev(gy, P256_GY);
    int ret = hw_point_mul(k, gx, gy, rx, ry, false);
    memset(k, 0, sizeof(k));
    if (ret != 0) {
        return -1;
    }
    pub[0] = 0x04;
    rev(pub + 1, rx);
    rev(pub + 1 + L, ry);
    return 0;
}

int dc_p256_keygen(uint8_t priv[L], uint8_t pub[DC_P256_PUB_LEN])
{
    random_scalar(priv);
    return dc_p256_public(priv, pub);
}

bool dc_p256_check_public(const uint8_t pub[DC_P256_PUB_LEN])
{
    if (pub[0] != 0x04) {
        return false;
    }
    uint8_t x[L], y[L];
    rev(x, pub + 1);
    rev(y, pub + 1 + L);
    ecc_acquire();
    ecc_hal_write_verify_param(x, y, L);
    ecc_hal_set_mode(ECC_MODE_VERIFY);
    ecc_run();
    int ok = ecc_hal_read_verify_result();
    ecc_release();
    return ok == 1;
}

int dc_p256_ecdh(const uint8_t priv[L], const uint8_t peer[DC_P256_PUB_LEN], uint8_t shared_x[L])
{
    if (!scalar_ok(priv) || peer[0] != 0x04) {
        return -1;
    }
    uint8_t k[L], px[L], py[L], rx[L], ry[L];
    rev(k, priv);
    rev(px, peer + 1);
    rev(py, peer + 1 + L);
    int ret = hw_point_mul(k, px, py, rx, ry, true);
    memset(k, 0, sizeof(k));
    if (ret != 0 || is_zero(rx)) {
        return -1;
    }
    rev(shared_x, rx);
    return 0;
}

int dc_p256_sign_with_k(const uint8_t priv[L], const uint8_t hash[32], const uint8_t k[L],
                        uint8_t r[L], uint8_t s[L])
{
    if (!scalar_ok(priv) || !scalar_ok(k)) {
        return -1;
    }
    uint8_t z[L], kl[L], dl[L], zl[L], rl[L], gx[L], gy[L], rx[L], ry[L], t[L], sl[L];

    memcpy(z, hash, L);
    if (cmp(z, P256_N) >= 0) {
        sub_n(z);
    }

    /* r = (k * G).x mod n */
    rev(kl, k);
    rev(gx, P256_GX);
    rev(gy, P256_GY);
    if (hw_point_mul(kl, gx, gy, rx, ry, false) != 0) {
        return -1;
    }
    rev(r, rx);
    if (cmp(r, P256_N) >= 0) {
        sub_n(r);
    }
    if (is_zero(r)) {
        return -1;
    }

    /* s = k^-1 * (z + r * d) mod n */
    rev(rl, r);
    rev(dl, priv);
    rev(zl, z);
    hw_mod_n(ECC_MODE_MOD_MUL, rl, dl, t);
    hw_mod_n(ECC_MODE_MOD_ADD, zl, t, t);
    hw_inverse_mul_n(kl, t, sl);
    rev(s, sl);

    memset(kl, 0, sizeof(kl));
    memset(dl, 0, sizeof(dl));
    memset(t, 0, sizeof(t));
    return is_zero(s) ? -1 : 0;
}

int dc_p256_sign(const uint8_t priv[L], const uint8_t hash[32], uint8_t r[L], uint8_t s[L])
{
    uint8_t k[L];
    for (int tries = 0; tries < 8; tries++) {
        random_scalar(k);
        int ret = dc_p256_sign_with_k(priv, hash, k, r, s);
        if (ret == 0) {
            memset(k, 0, sizeof(k));
            return 0;
        }
    }
    memset(k, 0, sizeof(k));
    return -1;
}

int dc_p256_verify(const uint8_t pub[DC_P256_PUB_LEN], const uint8_t hash[32],
                   const uint8_t r[L], const uint8_t s[L])
{
    if (pub[0] != 0x04 || !scalar_ok(r) || !scalar_ok(s)) {
        return -1;
    }
    uint8_t hl[L], rl[L], sl[L], qx[L], qy[L];
    rev(hl, hash);
    rev(rl, r);
    rev(sl, s);
    rev(qx, pub + 1);
    rev(qy, pub + 1 + L);

    esp_crypto_ecdsa_lock_acquire();
    esp_crypto_ecdsa_enable_periph_clk(true);
    esp_crypto_ecc_enable_periph_clk(true);
#if SOC_KEY_MANAGER_ECDSA_KEY_DEPLOY
    esp_crypto_key_mgr_enable_periph_clk(true);
#endif
#if SOC_ECDSA_USES_MPI
    bool mpi = ecdsa_ll_is_mpi_required();
    if (mpi) {
        esp_crypto_mpi_enable_periph_clk(true);
    }
#endif

    ecdsa_hal_config_t conf = {
        .mode = ECDSA_MODE_SIGN_VERIFY,
        .curve = ECDSA_CURVE_SECP256R1,
        .sha_mode = ECDSA_Z_USER_PROVIDED,
    };
    int ret = ecdsa_hal_verify_signature(&conf, hl, rl, sl, qx, qy, L);

#if SOC_ECDSA_USES_MPI
    if (mpi) {
        esp_crypto_mpi_enable_periph_clk(false);
    }
#endif
#if SOC_KEY_MANAGER_ECDSA_KEY_DEPLOY
    esp_crypto_key_mgr_enable_periph_clk(false);
#endif
    esp_crypto_ecc_enable_periph_clk(false);
    esp_crypto_ecdsa_enable_periph_clk(false);
    esp_crypto_ecdsa_lock_release();
    return ret == 0 ? 0 : -1;
}
