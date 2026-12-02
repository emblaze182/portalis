#include "app_update.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dc_sha256.h"
#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_pm.h"
#include "esp_secure_boot.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "app_backlight.h"
#include "app_ui.h"
#include "app_hw.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

static const char *TAG = "update";

#define CONFIRM_LIMIT_US  (5 * 60 * 1000000LL)          /* register within 5 min or roll back */
#define HELLO_EVERY_US    (3 * 24 * 3600 * 1000000LL)   /* At start and every 3 days */
#define STALL_US          (60 * 1000000LL)              /* no data this long: fetch again */
#define RETRY_US          (60 * 1000000LL)              /* after a failed fetch */
#define FW_NS_PREFIX      "fw/"
#define WRITE_STEP        (16 * 1024)
#define WRITE_WDT_MS      60000                         /* task watchdog while writing */

typedef enum {
    UP_NONE,        /* no offer */
    UP_OFFERED,     /* offer taken, download not running */
    UP_FETCHING,
    UP_WRITING,     /* checked and written by the writer task */
    UP_READY,       /* next boot is the new image: restart when no call runs */
    UP_FAILED,      /* this offer failed for good this boot */
} up_state_t;

static volatile up_state_t s_state;
static char s_ver[24], s_failed_ver[24];
static size_t s_size;
static uint8_t s_sha[32];
static uint32_t s_objects, s_next;
static uint8_t *s_buf;
static size_t s_have;
static size_t s_have_done;       /* bytes of the complete objects before s_next */
static int64_t s_progress_us, s_retry_at_us;
static int s_fetch_failures;

/* per session */
static uint64_t s_session = UINT64_MAX;
static int s_system_sub = -1;
static bool s_hello_due;
static bool s_hopped;           /* the next session is a hop: no hello */
static int64_t s_next_hello_us;
static char s_offer_text[160];
static size_t s_offer_len;

static esp_timer_handle_t s_confirm_timer;

/* Full CPU speed while an image is fetched or written (pass 3). */
static void fast(bool on)
{
    static esp_pm_lock_handle_t lock;
    static bool held;
    if (!lock) esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "update", &lock);
    if (!lock || on == held) return;
    if (on) esp_pm_lock_acquire(lock);
    else esp_pm_lock_release(lock);
    held = on;
}

/* --- version ----------------------------------------------------------- */

const char *app_update_version(void)
{
    return esp_app_get_description()->version;
}

const char *app_update_hash8(void)
{
    static char hex[9];
    if (!hex[0]) {
        const uint8_t *h = esp_app_get_description()->app_elf_sha256;
        snprintf(hex, sizeof(hex), "%02x%02x%02x%02x", h[0], h[1], h[2], h[3]);
    }
    return hex;
}

/* --- confirm or roll back ---------------------------------------------- */

static void confirm_timeout(void *arg)
{
    ESP_LOGE(TAG, "new firmware %s did not register in %lld min: back to the previous one",
             app_update_version(), (long long)(CONFIRM_LIMIT_US / 60000000));
    esp_ota_mark_app_invalid_rollback_and_reboot();
}

esp_err_t app_update_init(void)
{
    const esp_partition_t *run = esp_ota_get_running_partition();
    esp_ota_img_states_t st;
    if (esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY) {
        ESP_LOGW(TAG, "new firmware %s in %s: must register within %lld min", app_update_version(),
                 run->label, (long long)(CONFIRM_LIMIT_US / 60000000));
        esp_timer_create_args_t a = { .callback = confirm_timeout, .name = "fw_confirm" };
        if (esp_timer_create(&a, &s_confirm_timer) == ESP_OK) esp_timer_start_once(s_confirm_timer, CONFIRM_LIMIT_US);
    }
    return ESP_OK;
}

void app_update_hop(void)
{
    s_hopped = true;
}

void app_update_confirm(void)
{
    static atomic_bool done;
    if (atomic_exchange(&done, true)) return;
    const esp_partition_t *run = esp_ota_get_running_partition();
    esp_ota_img_states_t st;
    if (esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY) {
        if (s_confirm_timer) esp_timer_stop(s_confirm_timer);
        esp_ota_mark_app_valid_cancel_rollback();
        ESP_LOGI(TAG, "new firmware %s in %s registered: kept", app_update_version(), run->label);
    } else {
        ESP_LOGI(TAG, "firmware %s (%s) in %s", app_update_version(), app_update_hash8(), run->label);
    }
}

/* --- offer ------------------------------------------------------------- */

static int hexval(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 :
           c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static void drop_download(void)
{
    free(s_buf);
    s_buf = NULL;
    s_have = s_have_done = 0;
    s_next = 0;
}

/* `update <version> <size> <sha256> <objects>` */
static void on_offer(const char *text)
{
    char ver[24], sha[65];
    unsigned long size, objects;
    if (sscanf(text, "update %23s %lu %64s %lu", ver, &size, sha, &objects) != 4 || strlen(sha) != 64) {
        ESP_LOGW(TAG, "not an offer: \"%s\"", text);
        return;
    }
    if (strcmp(ver, app_update_version()) == 0) {
        ESP_LOGI(TAG, "offer %s: running it already", ver);
        return;
    }
    if (strcmp(ver, s_failed_ver) == 0) return;           /* tried this boot, failed */
    if ((s_state == UP_FETCHING || s_state == UP_OFFERED || s_state >= UP_WRITING) && strcmp(ver, s_ver) == 0) {
        return;                                            /* the same offer again */
    }
    const esp_partition_t *slot = esp_ota_get_next_update_partition(NULL);
    if (!slot || size == 0 || size > slot->size || objects == 0 || objects > 4096) {
        ESP_LOGW(TAG, "offer %s refused: %lu bytes in %lu objects (slot %lu)", ver, size, objects,
                 slot ? (unsigned long)slot->size : 0UL);
        return;
    }
    if (s_state == UP_WRITING || s_state == UP_READY) {
        ESP_LOGI(TAG, "offer %s: %s is being installed, later", ver, s_ver);
        return;
    }
    uint8_t h[32];
    for (int i = 0; i < 32; i++) {
        int a = hexval(sha[2 * i]), b = hexval(sha[2 * i + 1]);
        if (a < 0 || b < 0) return;
        h[i] = (uint8_t)(a << 4 | b);
    }
    drop_download();
    s_buf = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_buf) {
        ESP_LOGE(TAG, "offer %s: no memory for %lu bytes", ver, size);
        return;
    }
    snprintf(s_ver, sizeof(s_ver), "%s", ver);
    s_size = size;
    memcpy(s_sha, h, 32);
    s_objects = objects;
    s_fetch_failures = 0;
    s_retry_at_us = 0;
    s_state = UP_OFFERED;
    ESP_LOGI(TAG, "offer: %s, %lu bytes in %lu objects", ver, size, objects);
}

/* The system track's objects, in pieces. */
static void on_system(void *ctx, uint64_t group, size_t total, size_t offset, const uint8_t *d, size_t n)
{
    if (offset == 0) s_offer_len = 0;
    if (total >= sizeof(s_offer_text) || offset != s_offer_len) return;
    memcpy(s_offer_text + s_offer_len, d, n);
    s_offer_len += n;
    if (s_offer_len == total) {
        s_offer_text[total] = '\0';
        if (strcmp(s_offer_text, "hello?") == 0) s_hello_due = true;   /* the service asks */
        else on_offer(s_offer_text);
    }
}

/* --- download ---------------------------------------------------------- */

/* The screen's bar: download and install, each 0..100%. */
static void show_progress(const char *what, unsigned percent)
{
    char text[64];
    snprintf(text, sizeof(text), "Firmware %s: %s %u%%", s_ver, what, percent);
    app_ui_set_update(text, (int)percent);
    app_backlight_touch();          /* the camera sees dark while flash is written */
}

static void on_piece(void *ctx, uint64_t group, uint64_t object, size_t total, size_t offset,
                     const uint8_t *d, size_t n)
{
    if (s_state != UP_FETCHING || group != s_next || object != 0) return;   /* one piece per group */
    /* An object starts (again, after a paused or stalled fetch): drop what
     * an earlier try left of it, or it would be in the image twice. */
    if (offset == 0) s_have = s_have_done;
    if (offset != s_have - s_have_done) return;          /* not the next piece */
    if (s_have + n > s_size) {
        ESP_LOGE(TAG, "%s: more data than offered", s_ver);
        s_state = UP_FAILED;
        snprintf(s_failed_ver, sizeof(s_failed_ver), "%s", s_ver);
        drop_download();
        return;
    }
    memcpy(s_buf + s_have, d, n);
    s_have += n;
    s_progress_us = esp_timer_get_time();
    if (offset + n == total) {
        s_next++;                                    /* the next group */
        s_have_done = s_have;
        show_progress("Downloading", s_next * 100 / s_objects);
        if (s_next % 32 == 0 || s_next == s_objects) {
            ESP_LOGI(TAG, "%s: %lu of %lu objects, %u kB", s_ver, (unsigned long)s_next,
                     (unsigned long)s_objects, (unsigned)(s_have / 1024));
        }
    }
}

static void wdt_timeout(uint32_t ms)
{
    esp_task_wdt_config_t c = {
        .timeout_ms = ms,
        .idle_core_mask = (1 << 0) | (1 << 1),
        .trigger_panic = false,
    };
    esp_task_wdt_reconfigure(&c);
}

/* Erases the whole slot at once, in 64 KB blocks, with the screen dark:
 * the erase stops all code in flash for about 15 s and the display's
 * refresh with it, which showed as cyan flashes. Erasing sector by sector
 * while writing gave many flashes instead of one long one; the
 * writing itself in 16 KB steps shows fine. */
static esp_err_t dark_erase(const esp_partition_t *slot, esp_ota_handle_t *oh)
{
    int64_t t0 = esp_timer_get_time();
    app_ui_set_dark(true);
    for (int ms = 0; !app_ui_dark() && ms < 1000; ms += 20) vTaskDelay(pdMS_TO_TICKS(20));
    vTaskDelay(pdMS_TO_TICKS(100));                    /* the black frame on the panel */
    int64_t t1 = esp_timer_get_time();
    esp_err_t e = esp_ota_begin(slot, s_size, oh);
    int64_t t2 = esp_timer_get_time();
    app_ui_set_dark(false);
    ESP_LOGI(TAG, "%s: screen dark in %lld ms, slot erased in %lld ms; screen back", s_ver,
             (long long)((t1 - t0) / 1000), (long long)((t2 - t1) / 1000));
    return e;
}

/* The signature of the image in memory, before anything is written: a
 * signed image is the app padded to 4 KB with one 4 KB signature sector
 * after it, signed over the padded app. Checked against the key that signed
 * the running firmware, as esp_ota_end does on flash afterwards. */
static bool signature_ok(void)
{
    const size_t sector = sizeof(ets_secure_boot_signature_t);
    if (s_size <= sector || s_size % 4096 != 0) return false;
    uint8_t digest[32];
    dc_sha256(s_buf, s_size - sector, digest);
    const ets_secure_boot_signature_t *sig = (const ets_secure_boot_signature_t *)(s_buf + s_size - sector);
    return esp_secure_boot_verify_sbv2_signature_block(sig, digest, NULL) == ESP_OK;
}

static void writer_task(void *arg)
{
    uint8_t h[32];
    dc_sha256(s_buf, s_size, h);
    const char *why = NULL;
    esp_err_t e = ESP_OK;
    const esp_partition_t *slot = esp_ota_get_next_update_partition(NULL);
    esp_ota_handle_t oh = 0;
    wdt_timeout(WRITE_WDT_MS);                           /* see below */
    show_progress("Installing", 0);
    if (memcmp(h, s_sha, 32) != 0) {
        why = "sha256 does not match the offer";
    } else if (!signature_ok()) {
        why = "signature not valid (checked in memory, nothing written)";
        e = ESP_ERR_OTA_VALIDATE_FAILED;
    } else if (!slot) {
        why = "no free slot";
    } else if ((e = dark_erase(slot, &oh)) != ESP_OK) {
        why = "begin";
    } else {
        /* While flash is erased and written, code in flash waits on both
         * cores; afterwards the voice front end catches up on core 1 and
         * the idle tasks do not run for seconds. That is expected here, so
         * the task watchdog waits longer for the write. */
        for (size_t o = 0; o < s_size && e == ESP_OK; o += WRITE_STEP) {
            size_t k = s_size - o < WRITE_STEP ? s_size - o : WRITE_STEP;
            e = esp_ota_write(oh, s_buf + o, k);
            show_progress("Installing", (unsigned)((o + k) * 100 / s_size));
            vTaskDelay(1);
        }

        if (e != ESP_OK) {
            why = "write";
            esp_ota_abort(oh);
        } else if ((e = esp_ota_end(oh)) != ESP_OK) {
            why = e == ESP_ERR_OTA_VALIDATE_FAILED ? "image or signature not valid" : "end";
        } else if ((e = esp_ota_set_boot_partition(slot)) != ESP_OK) {
            why = "set boot slot";
        }
    }
    wdt_timeout(CONFIG_ESP_TASK_WDT_TIMEOUT_S * 1000);
    drop_download();
    if (why) {
        app_ui_set_update(NULL, 0);
        ESP_LOGE(TAG, "%s not installed: %s (%s)", s_ver, why, esp_err_to_name(e));
        snprintf(s_failed_ver, sizeof(s_failed_ver), "%s", s_ver);
        s_state = UP_FAILED;
    } else {
        ESP_LOGI(TAG, "%s written to %s, signature good: restart when no call runs", s_ver, slot->label);
        s_state = UP_READY;
    }
    vTaskDelete(NULL);
}

static void on_fetch_done(void *ctx, bool ok, uint64_t code, const char *reason)
{
    if (s_state != UP_FETCHING) return;
    if (ok && s_next == s_objects && s_have == s_size) {
        ESP_LOGI(TAG, "%s: downloaded, %u bytes: checking and writing", s_ver, (unsigned)s_size);
        s_state = UP_WRITING;
        if (xTaskCreate(writer_task, "fw_write", 6144, NULL, 2, NULL) != pdPASS) {
            s_state = UP_OFFERED;
            s_retry_at_us = esp_timer_get_time() + RETRY_US;
        }
        return;
    }
    s_fetch_failures++;
    ESP_LOGW(TAG, "%s: fetch ended at object %lu of %lu: %s%s (0x%llx)", s_ver, (unsigned long)s_next,
             (unsigned long)s_objects, ok ? "incomplete" : "failed", reason && reason[0] ? ", " : "",
             (unsigned long long)code);
    s_state = UP_OFFERED;
    s_retry_at_us = esp_timer_get_time() + (ok ? 0 : RETRY_US);
}

/* --- tick -------------------------------------------------------------- */

void app_update_tick(moq_client_t *m, uint64_t session, bool registered, bool call_idle,
                     int64_t now, update_send_fn send, void *ctx)
{
    if (session != s_session) {                      /* a new session */
        s_session = session;
        s_system_sub = -1;
        /* A new connection says hello; a hop (make before break, the same
         * doorbell online all along) does not. The 3-day hello stays. */
        if (!s_hopped) s_hello_due = true;
        s_hopped = false;
        if (s_state == UP_FETCHING) s_state = UP_OFFERED;   /* that fetch went with the session */
    }
    if (!registered) return;
    if (s_system_sub < 0) s_system_sub = moq_media_subscribe_parts(m, "system", on_system, NULL);

    if (now >= s_next_hello_us) s_hello_due = true;
    if (s_hello_due) {
        char text[96];
        int n = snprintf(text, sizeof(text), "hello fw %s %s board %s display %s camera %s", app_update_version(),
                         app_update_hash8(), CONFIG_APP_BOARD_NAME,
                         app_hw_display() ? "yes" : "no", app_hw_camera() ? "yes" : "no");
        if (send(text, (size_t)n, ctx) == 0) {
            s_hello_due = false;
            s_next_hello_us = now + HELLO_EVERY_US;
        }
    }

    fast(s_state == UP_FETCHING || s_state == UP_WRITING || s_state == UP_READY);
    switch (s_state) {
    case UP_OFFERED:
        if (call_idle && now >= s_retry_at_us) {
            char ns[48];
            snprintf(ns, sizeof(ns), FW_NS_PREFIX "%s", CONFIG_APP_BOARD_NAME);
            if (moq_fetch(m, ns, s_ver, s_next, 0, s_objects - 1, 0, on_piece, on_fetch_done, NULL) == 0) {
                ESP_LOGI(TAG, "fetching %s/%s from object %lu", ns, s_ver, (unsigned long)s_next);
                s_state = UP_FETCHING;
                s_progress_us = now;
            } else {
                s_retry_at_us = now + RETRY_US;
            }
        }
        break;
    case UP_FETCHING:
        if (!call_idle) {
            ESP_LOGI(TAG, "%s: a call: download paused at object %lu", s_ver, (unsigned long)s_next);
            app_ui_set_update(NULL, 0);
            moq_fetch_cancel(m);
            s_state = UP_OFFERED;
        } else if (now - s_progress_us > STALL_US) {
            ESP_LOGW(TAG, "%s: no data for %lld s: fetching again", s_ver, (long long)(STALL_US / 1000000));
            moq_fetch_cancel(m);
            s_state = UP_OFFERED;
        }
        break;
    case UP_READY:
        if (call_idle) {
            ESP_LOGW(TAG, "restarting into %s", s_ver);
            char text[64];
            snprintf(text, sizeof(text), "Firmware %s: restarting", s_ver);
            app_ui_set_update(text, 100);
            vTaskDelay(pdMS_TO_TICKS(1500));
            app_ui_before_restart();
            esp_restart();
        }
        break;
    default:
        break;
    }
}
