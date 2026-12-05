/*
 * The AES test, only with CONFIG_APP_AES_TEST: why the AES hardware's DMA
 * once never finished (the session task stuck in aes_hal_wait_done), and
 * what the software GCM (dc_aes_sw.c) would cost instead.
 *
 * - A watcher on CPU 1 logs every hardware AES call that has been inside
 *   for 0.5 s, with what it was given, before the task watchdog restarts
 *   the doorbell.
 * - At the start, both engines timed for each size, idle.
 * - The traffic (QUIC, TLS) changes engine every 20 s; the cost of each
 *   per kilobyte is logged every 10 s, so a call shows both.
 * - A stress task, below the session, seals, opens and encrypts blocks of
 *   every size QUIC uses at every offset, on the hardware, about 100 a
 *   second, and checks each result against the software.
 */
#include "app_aes_test.h"
#include "sdkconfig.h"

#if CONFIG_APP_AES_TEST
#include <string.h>
#include "dc_aes_sw.h"
#include "dc_aes_test.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "aes_test";

#define SWITCH_US   (20 * 1000000LL)
#define STATS_US    (10 * 1000000LL)
#define BUF         (1452 + 64)

static uint8_t s_in[BUF], s_out[BUF], s_ref[BUF], s_back[BUF], s_aad[128];

static void watch_task(void *arg)
{
    while (1) {
        dc_aes_watch_report(500 * 1000);
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

static void fill(uint8_t *p, size_t n)
{
    esp_fill_random(p, n);
}

/* Both engines, each size, idle; microseconds per call. */
static void bench(void)
{
    static const size_t sizes[] = { 16, 64, 300, 600, 1200, 1452 };
    uint8_t key[16], iv[12], tag[16];
    fill(key, 16);
    fill(iv, 12);
    fill(s_in, BUF);
    fill(s_aad, 32);
    dc_aes128_gcm_t g = { 0 };
    dc_aes128_gcm_init(&g, key);
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t n = sizes[i];
        int64_t us[4];
        for (int e = 0; e < 4; e++) {
            bool hw = e < 2, open = e & 1;
            int64_t t0 = esp_timer_get_time();
            for (int k = 0; k < 200; k++) {
                if (!open) dc_aes_test_seal(&g, hw, iv, s_aad, 20, s_in, n, s_out, tag);
                else dc_aes_test_open(&g, hw, iv, s_aad, 20, s_ref, n, tag, s_back);
                if (!open && k == 0) memcpy(s_ref, s_out, n);
            }
            us[e] = (esp_timer_get_time() - t0) / 200;
        }
        ESP_LOGI(TAG, "%4u bytes: seal hardware %lld us, software %lld us; open hardware %lld us, software %lld us",
                 (unsigned)n, us[0], us[2], us[1], us[3]);
    }
    dc_aes128_gcm_free(&g);
    dc_aes128_ecb_t e;
    dc_aes128_ecb_init(&e, key);
    int64_t us[2];
    for (int k = 0; k < 2; k++) {
        int64_t t0 = esp_timer_get_time();
        for (int j = 0; j < 1000; j++) dc_aes_test_ecb(&e, k == 0, s_in, s_out);
        us[k] = esp_timer_get_time() - t0;
    }
    ESP_LOGI(TAG, "one block (header protection): hardware %lld.%03lld us, software %lld.%03lld us",
             us[0] / 1000, us[0] % 1000, us[1] / 1000, us[1] % 1000);
    dc_aes128_ecb_free(&e);
}

static void log_stats(bool sw_now)
{
    dc_aes_stats_t st[2];
    dc_aes_stats_take(st);
    for (int e = 0; e < 2; e++) {
        const dc_aes_stats_t *s = &st[e];
        if (!s->seal.n && !s->open.n) continue;
        ESP_LOGI(TAG, "traffic on the %s: seal %lu (%llu KB, %llu us/KB), open %lu (%llu KB, %llu us/KB), "
                 "blocks %lu (%llu us)", e ? "software" : "hardware",
                 (unsigned long)s->seal.n, s->seal.bytes / 1024, s->seal.bytes ? s->seal.us * 1024 / s->seal.bytes : 0,
                 (unsigned long)s->open.n, s->open.bytes / 1024, s->open.bytes ? s->open.us * 1024 / s->open.bytes : 0,
                 (unsigned long)s->ecb.n, s->ecb.us);
    }
    (void)sw_now;
}

/* One random case on the hardware, checked against the software. */
static uint32_t s_cases, s_wrong;

static void one_case(dc_aes128_gcm_t *g, dc_aes128_ecb_t *e)
{
    uint32_t r = esp_random();
    size_t len = r % 1453;
    size_t in_off = (r >> 11) & 63, out_off = (r >> 17) & 63, aad_off = (r >> 23) & 63;
    size_t aad_len = esp_random() % 65;
    uint8_t iv[12], tag[16], tag_ref[16];
    fill(iv, 12);
    fill(s_in + in_off, len);
    fill(s_aad + aad_off, aad_len);
    int a = dc_aes_test_seal(g, true, iv, s_aad + aad_off, aad_len, s_in + in_off, len, s_out + out_off, tag);
    dc_aes_test_seal(g, false, iv, s_aad + aad_off, aad_len, s_in + in_off, len, s_ref, tag_ref);
    int b = dc_aes_test_open(g, true, iv, s_aad + aad_off, aad_len, s_ref, len, tag_ref, s_back + in_off);
    s_cases++;
    if (a || b || memcmp(s_out + out_off, s_ref, len) || memcmp(tag, tag_ref, 16) ||
        memcmp(s_back + in_off, s_in + in_off, len)) {
        if (++s_wrong <= 20) {
            ESP_LOGE(TAG, "hardware differs: len %u, in +%u, out +%u, aad %u +%u (seal %d, open %d)",
                     (unsigned)len, (unsigned)in_off, (unsigned)out_off, (unsigned)aad_len, (unsigned)aad_off, a, b);
        }
    }
    uint8_t blk[16], blk_ref[16];
    dc_aes_test_ecb(e, true, s_in + in_off, blk);
    dc_aes_test_ecb(e, false, s_in + in_off, blk_ref);
    if (memcmp(blk, blk_ref, 16) && ++s_wrong <= 20) ESP_LOGE(TAG, "hardware block differs");
}

static void test_task(void *arg)
{
    dc_aes_sw_prepare();
    bench();
    uint8_t key[16];
    fill(key, 16);
    dc_aes128_gcm_t g = { 0 };
    dc_aes128_gcm_init(&g, key);
    dc_aes128_ecb_t e;
    dc_aes128_ecb_init(&e, key);
    int64_t next_switch = esp_timer_get_time() + SWITCH_US, next_stats = esp_timer_get_time() + STATS_US;
    ESP_LOGI(TAG, "traffic on the hardware; stress running");
    while (1) {
        for (int i = 0; i < 10; i++) one_case(&g, &e);
        int64_t now = esp_timer_get_time();
        if (now >= next_stats) {
            log_stats(dc_aes_software);
            ESP_LOGI(TAG, "stress: %lu cases, %lu wrong", (unsigned long)s_cases, (unsigned long)s_wrong);
            next_stats = now + STATS_US;
        }
        if (now >= next_switch) {
            log_stats(dc_aes_software);
            dc_aes_software = !dc_aes_software;
            ESP_LOGI(TAG, "traffic now on the %s", dc_aes_software ? "software" : "hardware");
            next_switch = now + SWITCH_US;
            next_stats = now + STATS_US;
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

void app_aes_test_start(void)
{
    dc_aes_sw_prepare();
    xTaskCreatePinnedToCore(watch_task, "aes_watch", 3072, NULL, 10, NULL, 1);
    xTaskCreate(test_task, "aes_test", 6144, NULL, 2, NULL);
}

#else
void app_aes_test_start(void) {}
#endif
