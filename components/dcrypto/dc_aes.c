#include <stdlib.h>
#include <string.h>
#include "dc_aes.h"
#include "esp_heap_caps.h"

/* --- AES-128-GCM and one-block AES, in software --------------------------
 *
 * The P4's AES unit is not used. ESP-IDF waits for it by polling with no
 * timeout below 2,000 bytes, and once it never finished: the session task
 * stuck for good. In calls the software also costs less: 559 against
 * 618 us per KB sent, all AES work counted (the received packets are
 * small, where the unit's DMA setup of about 100 us dominates). Idle, a
 * full packet takes 480 us against 137 us on the unit.
 *
 * The expanded key and the GHASH table (432 bytes) in internal RAM. Only
 * 96-bit IVs.
 */

/* Cleared so that no key stays behind in freed memory. */
static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

int dc_aes128_gcm_init(dc_aes128_gcm_t *c, const uint8_t key[DC_AES128_KEY_LEN])
{
    c->gcm = heap_caps_malloc(sizeof(dc_gcm_sw_t), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!c->gcm) return -1;
    dc_gcm_sw_init(c->gcm, key);
    return 0;
}

void dc_aes128_gcm_free(dc_aes128_gcm_t *c)
{
    if (!c->gcm) return;
    wipe(c->gcm, sizeof(*c->gcm));
    free(c->gcm);
    c->gcm = NULL;
}

int dc_aes128_gcm_seal(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t len, uint8_t *ct,
                       uint8_t tag[DC_GCM_TAG_LEN])
{
    if (!c->gcm) return -1;
    dc_gcm_sw_seal(c->gcm, iv, aad, aad_len, pt, len, ct, tag);
    return 0;
}

int dc_aes128_gcm_open(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t len, const uint8_t tag[DC_GCM_TAG_LEN],
                       uint8_t *pt)
{
    if (!c->gcm) return -1;
    return dc_gcm_sw_open(c->gcm, iv, aad, aad_len, ct, len, tag, pt);
}

/* --- AES, one block (header protection) --------------------------------- */

int dc_aes128_ecb_init(dc_aes128_ecb_t *c, const uint8_t key[DC_AES128_KEY_LEN])
{
    dc_aes_sw_init(&c->aes, key);
    return 0;
}

void dc_aes128_ecb_free(dc_aes128_ecb_t *c)
{
    wipe(c, sizeof(*c));
}

int dc_aes128_ecb_encrypt(dc_aes128_ecb_t *c, const uint8_t in[16], uint8_t out[16])
{
    dc_aes_sw_block(&c->aes, in, out);
    return 0;
}
