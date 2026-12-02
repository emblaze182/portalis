#include <stdlib.h>
#include "dc_aes.h"
#include "esp_heap_caps.h"

/* --- AES-128-GCM on the P4's AES hardware --------------------------------
 *
 * About 330 us for a 1400-byte packet, with or without a call. A
 * table-based software GCM was tried and was no faster, so it is
 * gone. The context lives in internal RAM. Only 96-bit IVs.
 */

int dc_aes128_gcm_init(dc_aes128_gcm_t *c, const uint8_t key[DC_AES128_KEY_LEN])
{
    c->gcm = heap_caps_calloc(1, sizeof(esp_gcm_context), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!c->gcm) return -1;
    esp_aes_gcm_init(c->gcm);
    return esp_aes_gcm_setkey(c->gcm, 0, key, 128) == 0 ? 0 : -1;
}

void dc_aes128_gcm_free(dc_aes128_gcm_t *c)
{
    if (!c->gcm) return;
    esp_aes_gcm_free(c->gcm);
    free(c->gcm);
    c->gcm = NULL;
}

int dc_aes128_gcm_seal(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t len, uint8_t *ct,
                       uint8_t tag[DC_GCM_TAG_LEN])
{
    return esp_aes_gcm_crypt_and_tag(c->gcm, ESP_AES_ENCRYPT, len, iv, DC_GCM_IV_LEN,
                                     aad, aad_len, pt, ct, DC_GCM_TAG_LEN, tag) == 0 ? 0 : -1;
}

int dc_aes128_gcm_open(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t len, const uint8_t tag[DC_GCM_TAG_LEN],
                       uint8_t *pt)
{
    return esp_aes_gcm_auth_decrypt(c->gcm, len, iv, DC_GCM_IV_LEN, aad, aad_len,
                                    tag, DC_GCM_TAG_LEN, ct, pt) == 0 ? 0 : -1;
}

/* --- AES-ECB, one block, on the hardware (header protection) ------------ */

int dc_aes128_ecb_init(dc_aes128_ecb_t *c, const uint8_t key[DC_AES128_KEY_LEN])
{
    esp_aes_init(&c->aes);
    return esp_aes_setkey(&c->aes, key, 128) == 0 ? 0 : -1;
}

void dc_aes128_ecb_free(dc_aes128_ecb_t *c)
{
    esp_aes_free(&c->aes);
}

int dc_aes128_ecb_encrypt(dc_aes128_ecb_t *c, const uint8_t in[16], uint8_t out[16])
{
    return esp_aes_crypt_ecb(&c->aes, ESP_AES_ENCRYPT, in, out) == 0 ? 0 : -1;
}
