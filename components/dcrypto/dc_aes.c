#include <stdlib.h>
#include "dc_aes.h"
#include "esp_heap_caps.h"

/* --- AES-128-GCM on the P4's AES hardware --------------------------------
 *
 * About 330 us for a 1400-byte packet, with or without a call. A
 * table-based software GCM costs about the same during a call (the memory
 * bus is the limit); it is in dc_aes_sw.c, used here only by the AES test.
 * The context lives in internal RAM. Only 96-bit IVs.
 */

#if CONFIG_APP_AES_TEST
#include "dc_aes_test.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/aes_ll.h"

/* Each task's hardware call in progress: what it was given, since when. */
typedef struct {
    TaskHandle_t task;
    const char *op;
    const void *aad, *in;
    void *out;
    size_t aad_len, len;
    volatile int64_t since_us;
    int64_t reported_us;
} watch_t;

static watch_t s_watch[6];
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static dc_aes_stats_t s_stats[2];
volatile bool dc_aes_software;

static watch_t *watch_enter(const char *op, const void *aad, size_t aad_len,
                            const void *in, void *out, size_t len)
{
    TaskHandle_t me = xTaskGetCurrentTaskHandle();
    watch_t *w = NULL;
    for (int i = 0; i < 6 && !w; i++) {
        if (s_watch[i].task == me) w = &s_watch[i];
    }
    if (!w) {
        taskENTER_CRITICAL(&s_mux);
        for (int i = 0; i < 6 && !w; i++) {
            if (!s_watch[i].task) {
                s_watch[i].task = me;
                w = &s_watch[i];
            }
        }
        taskEXIT_CRITICAL(&s_mux);
        if (!w) return NULL;
    }
    w->op = op;
    w->aad = aad;
    w->aad_len = aad_len;
    w->in = in;
    w->out = out;
    w->len = len;
    w->since_us = esp_timer_get_time();
    return w;
}

static void watch_leave(watch_t *w)
{
    if (w) w->since_us = 0;
}

int dc_aes_watch_report(int64_t limit_us)
{
    int64_t now = esp_timer_get_time();
    int stuck = 0;
    for (int i = 0; i < 6; i++) {
        watch_t *w = &s_watch[i];
        int64_t since = w->since_us;
        if (!w->task || !since || now - since < limit_us) continue;
        stuck++;
        if (w->reported_us == since) continue;
        w->reported_us = since;
        ESP_LOGE("aes_test", "AES stuck %lld ms in task %s: %s, aad %p+%u, in %p, out %p, len %u; "
                 "AES state %d", (long long)((now - since) / 1000), pcTaskGetName(w->task), w->op,
                 w->aad, (unsigned)w->aad_len, w->in, w->out, (unsigned)w->len, (int)aes_ll_get_state());
    }
    return stuck;
}

static void count(dc_aes_count_t *c, size_t bytes, int64_t us)
{
    taskENTER_CRITICAL(&s_mux);
    c->n++;
    c->bytes += bytes;
    c->us += (uint64_t)us;
    taskEXIT_CRITICAL(&s_mux);
}

void dc_aes_stats_take(dc_aes_stats_t out[2])
{
    taskENTER_CRITICAL(&s_mux);
    out[0] = s_stats[0];
    out[1] = s_stats[1];
    s_stats[0] = s_stats[1] = (dc_aes_stats_t){ 0 };
    taskEXIT_CRITICAL(&s_mux);
}

#define WATCH(op, aad, aad_len, in, out, len) watch_t *w_ = watch_enter(op, aad, aad_len, in, out, len)
#define UNWATCH() watch_leave(w_)
#else
#define WATCH(op, aad, aad_len, in, out, len) do {} while (0)
#define UNWATCH() do {} while (0)
#endif

static int hw_seal(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN], const uint8_t *aad, size_t aad_len,
                   const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[DC_GCM_TAG_LEN])
{
    WATCH("seal", aad, aad_len, pt, ct, len);
    int r = esp_aes_gcm_crypt_and_tag(c->gcm, ESP_AES_ENCRYPT, len, iv, DC_GCM_IV_LEN,
                                      aad, aad_len, pt, ct, DC_GCM_TAG_LEN, tag) == 0 ? 0 : -1;
    UNWATCH();
    return r;
}

static int hw_open(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN], const uint8_t *aad, size_t aad_len,
                   const uint8_t *ct, size_t len, const uint8_t tag[DC_GCM_TAG_LEN], uint8_t *pt)
{
    WATCH("open", aad, aad_len, ct, pt, len);
    int r = esp_aes_gcm_auth_decrypt(c->gcm, len, iv, DC_GCM_IV_LEN, aad, aad_len,
                                     tag, DC_GCM_TAG_LEN, ct, pt) == 0 ? 0 : -1;
    UNWATCH();
    return r;
}

static int hw_ecb(dc_aes128_ecb_t *c, const uint8_t in[16], uint8_t out[16])
{
    WATCH("ecb", NULL, 0, in, out, 16);
    int r = esp_aes_crypt_ecb(&c->aes, ESP_AES_ENCRYPT, in, out) == 0 ? 0 : -1;
    UNWATCH();
    return r;
}

int dc_aes128_gcm_init(dc_aes128_gcm_t *c, const uint8_t key[DC_AES128_KEY_LEN])
{
    c->gcm = heap_caps_calloc(1, sizeof(esp_gcm_context), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!c->gcm) return -1;
    esp_aes_gcm_init(c->gcm);
#if CONFIG_APP_AES_TEST
    c->sw = heap_caps_malloc(sizeof(dc_gcm_sw_t), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (c->sw) dc_gcm_sw_init(c->sw, key);
#endif
    return esp_aes_gcm_setkey(c->gcm, 0, key, 128) == 0 ? 0 : -1;
}

void dc_aes128_gcm_free(dc_aes128_gcm_t *c)
{
#if CONFIG_APP_AES_TEST
    free(c->sw);
    c->sw = NULL;
#endif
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
#if CONFIG_APP_AES_TEST
    bool sw = dc_aes_software && c->sw;
    int64_t t0 = esp_timer_get_time();
    int r = 0;
    if (sw) dc_gcm_sw_seal(c->sw, iv, aad, aad_len, pt, len, ct, tag);
    else r = hw_seal(c, iv, aad, aad_len, pt, len, ct, tag);
    count(&s_stats[sw].seal, len, esp_timer_get_time() - t0);
    return r;
#else
    return hw_seal(c, iv, aad, aad_len, pt, len, ct, tag);
#endif
}

int dc_aes128_gcm_open(dc_aes128_gcm_t *c, const uint8_t iv[DC_GCM_IV_LEN],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t len, const uint8_t tag[DC_GCM_TAG_LEN],
                       uint8_t *pt)
{
#if CONFIG_APP_AES_TEST
    bool sw = dc_aes_software && c->sw;
    int64_t t0 = esp_timer_get_time();
    int r = sw ? dc_gcm_sw_open(c->sw, iv, aad, aad_len, ct, len, tag, pt)
               : hw_open(c, iv, aad, aad_len, ct, len, tag, pt);
    count(&s_stats[sw].open, len, esp_timer_get_time() - t0);
    return r;
#else
    return hw_open(c, iv, aad, aad_len, ct, len, tag, pt);
#endif
}

/* --- AES-ECB, one block, on the hardware (header protection) ------------ */

int dc_aes128_ecb_init(dc_aes128_ecb_t *c, const uint8_t key[DC_AES128_KEY_LEN])
{
    esp_aes_init(&c->aes);
#if CONFIG_APP_AES_TEST
    dc_aes_sw_init(&c->sw, key);
#endif
    return esp_aes_setkey(&c->aes, key, 128) == 0 ? 0 : -1;
}

void dc_aes128_ecb_free(dc_aes128_ecb_t *c)
{
    esp_aes_free(&c->aes);
}

int dc_aes128_ecb_encrypt(dc_aes128_ecb_t *c, const uint8_t in[16], uint8_t out[16])
{
#if CONFIG_APP_AES_TEST
    bool sw = dc_aes_software;
    int64_t t0 = esp_timer_get_time();
    int r = 0;
    if (sw) dc_aes_sw_block(&c->sw, in, out);
    else r = hw_ecb(c, in, out);
    count(&s_stats[sw].ecb, 16, esp_timer_get_time() - t0);
    return r;
#else
    return hw_ecb(c, in, out);
#endif
}

#if CONFIG_APP_AES_TEST
int dc_aes_test_seal(dc_aes128_gcm_t *c, bool hw, const uint8_t iv[DC_GCM_IV_LEN],
                     const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t len,
                     uint8_t *ct, uint8_t tag[DC_GCM_TAG_LEN])
{
    if (hw) return hw_seal(c, iv, aad, aad_len, pt, len, ct, tag);
    if (!c->sw) return -1;
    dc_gcm_sw_seal(c->sw, iv, aad, aad_len, pt, len, ct, tag);
    return 0;
}

int dc_aes_test_open(dc_aes128_gcm_t *c, bool hw, const uint8_t iv[DC_GCM_IV_LEN],
                     const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t len,
                     const uint8_t tag[DC_GCM_TAG_LEN], uint8_t *pt)
{
    if (hw) return hw_open(c, iv, aad, aad_len, ct, len, tag, pt);
    return c->sw ? dc_gcm_sw_open(c->sw, iv, aad, aad_len, ct, len, tag, pt) : -1;
}

int dc_aes_test_ecb(dc_aes128_ecb_t *c, bool hw, const uint8_t in[16], uint8_t out[16])
{
    if (hw) return hw_ecb(c, in, out);
    dc_aes_sw_block(&c->sw, in, out);
    return 0;
}
#endif
