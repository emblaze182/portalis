#include "app_settings.h"

#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "dc_sha256.h"
#include "esp_random.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

static const char *TAG = "settings";

#define NVS_NS        "doorbell"
#define NVS_KEY       "settings"
#define SAVE_DELAY_US (5 * 1000000LL)    /* sliders move often: write once they rest */
#define JSON_MAX      512
#define NVS_KEY_PW    "console_pw"     /* salt (16) + SHA-256 (32) */
#define PW_SALT       16
#define PW_MIN        4
#define PW_MAX        32
static settings_t s_cur = {
    .alias = "",
    .speaker = 100,
    .mic = 33,
    .brightness = 100,
    .ring_hold_ms = CONFIG_APP_RING_HOLD_MS,
    .agc_gain_db = 12,
    .button_mode = "auto",
    .button_stuck_s = 60,
    .button_flicker = 6,
    .test_interval_h = 24,
};
static SemaphoreHandle_t s_lock;
static esp_timer_handle_t s_save_timer;
static settings_changed_fn s_changed;

static int clamp(int v, int lo, int hi)
{
    return v < lo ? lo : v > hi ? hi : v;
}

/* Copies the known fields of `o` into `s`; returns how many. */
static int merge(settings_t *s, const cJSON *o)
{
    int n = 0;
    const cJSON *f;
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "alias")) && cJSON_IsString(f)) {
        /* printable characters only, at most the room there is */
        size_t k = 0;
        for (const unsigned char *p = (const unsigned char *)f->valuestring; *p && k < sizeof(s->alias) - 1; p++) {
            if (*p >= 0x20 && *p != 0x7F) s->alias[k++] = (char)*p;
        }
        s->alias[k] = '\0';
        n++;
    }
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "speaker")) && cJSON_IsNumber(f)) {
        s->speaker = clamp(f->valueint, 0, 100);
        n++;
    }
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "mic")) && cJSON_IsNumber(f)) {
        s->mic = clamp(f->valueint, 0, 42);
        n++;
    }
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "brightness")) && cJSON_IsNumber(f)) {
        s->brightness = clamp(f->valueint, 25, 200);
        n++;
    }
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "agc_gain_db")) && cJSON_IsNumber(f)) {
        s->agc_gain_db = clamp(f->valueint, 0, 30);
        n++;
    }
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "button_mode")) && cJSON_IsString(f) &&
        (!strcmp(f->valuestring, "auto") || !strcmp(f->valuestring, "open") || !strcmp(f->valuestring, "closed"))) {
        snprintf(s->button_mode, sizeof(s->button_mode), "%s", f->valuestring);
        n++;
    }
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "button_stuck_s")) && cJSON_IsNumber(f)) {
        s->button_stuck_s = clamp(f->valueint, 10, 600);
        n++;
    }
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "button_flicker")) && cJSON_IsNumber(f)) {
        s->button_flicker = clamp(f->valueint, 3, 50);
        n++;
    }
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "test_interval_h")) && cJSON_IsNumber(f)) {
        s->test_interval_h = clamp(f->valueint, 1, 72);    /* at least every 3 days */
        n++;
    }
    if ((f = cJSON_GetObjectItemCaseSensitive(o, "ring_hold_ms")) && cJSON_IsNumber(f)) {
        s->ring_hold_ms = clamp(f->valueint, 0, 10000);
        n++;
    }
    return n;
}

static size_t to_json(const settings_t *s, char *out, size_t cap)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return 0;
    cJSON_AddNumberToObject(o, "v", 1);
    cJSON_AddStringToObject(o, "alias", s->alias);
    cJSON_AddNumberToObject(o, "speaker", s->speaker);
    cJSON_AddNumberToObject(o, "mic", s->mic);
    cJSON_AddNumberToObject(o, "brightness", s->brightness);
    cJSON_AddNumberToObject(o, "ring_hold_ms", s->ring_hold_ms);
    cJSON_AddNumberToObject(o, "agc_gain_db", s->agc_gain_db);
    cJSON_AddStringToObject(o, "button_mode", s->button_mode);
    cJSON_AddNumberToObject(o, "button_stuck_s", s->button_stuck_s);
    cJSON_AddNumberToObject(o, "button_flicker", s->button_flicker);
    cJSON_AddNumberToObject(o, "test_interval_h", s->test_interval_h);
    bool ok = cJSON_PrintPreallocated(o, out, (int)cap, false);
    cJSON_Delete(o);
    return ok ? strlen(out) : 0;
}

static void save(void *arg)
{
    char json[JSON_MAX];
    settings_t s;
    app_settings_get(&s);
    size_t n = to_json(&s, json, sizeof(json));
    nvs_handle_t h;
    if (!n || nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        ESP_LOGE(TAG, "not saved");
        return;
    }
    esp_err_t e = nvs_set_str(h, NVS_KEY, json);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    if (e == ESP_OK) ESP_LOGI(TAG, "saved: %s", json);
    else ESP_LOGE(TAG, "not saved: %s", esp_err_to_name(e));
}

esp_err_t app_settings_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) return ESP_ERR_NO_MEM;
    esp_timer_create_args_t a = { .callback = save, .name = "settings_save" };
    esp_timer_create(&a, &s_save_timer);

    /* NVS may not be up yet (app_identity starts it later and repairs it
     * if needed); without it the defaults stand. */
    esp_err_t e = nvs_flash_init();
    nvs_handle_t h;
    char json[JSON_MAX];
    size_t len = sizeof(json);
    if (e == ESP_OK && nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        e = nvs_get_str(h, NVS_KEY, json, &len);
        nvs_close(h);
        if (e == ESP_OK) {
            cJSON *o = cJSON_Parse(json);
            if (cJSON_IsObject(o)) merge(&s_cur, o);
            cJSON_Delete(o);
        }
    }
    len = to_json(&s_cur, json, sizeof(json));
    ESP_LOGI(TAG, "%s", len ? json : "?");
    return ESP_OK;
}

void app_settings_get(settings_t *out)
{
    if (s_lock) xSemaphoreTake(s_lock, portMAX_DELAY);
    *out = s_cur;
    if (s_lock) xSemaphoreGive(s_lock);
}

/* --- serial console password ------------------------------------- */

static void pw_hash(const uint8_t salt[PW_SALT], const char *pw, uint8_t out[DC_SHA256_LEN])
{
    uint8_t buf[PW_SALT + PW_MAX];
    size_t n = strlen(pw);
    if (n > PW_MAX) n = PW_MAX;
    memcpy(buf, salt, PW_SALT);
    memcpy(buf + PW_SALT, pw, n);
    dc_sha256(buf, PW_SALT + n, out);
    memset(buf, 0, sizeof(buf));
}

static bool pw_valid(const char *pw)
{
    size_t n = strlen(pw);
    if (n < PW_MIN || n > PW_MAX) return false;
    for (const unsigned char *p = (const unsigned char *)pw; *p; p++) {
        if (*p <= 0x20 || *p >= 0x7F) return false;
    }
    return true;
}

static bool pw_set(const char *pw)
{
    uint8_t blob[PW_SALT + DC_SHA256_LEN];
    esp_fill_random(blob, PW_SALT);
    pw_hash(blob, pw, blob + PW_SALT);
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e == ESP_OK) {
        e = nvs_set_blob(h, NVS_KEY_PW, blob, sizeof(blob));
        if (e == ESP_OK) e = nvs_commit(h);
        nvs_close(h);
    }
    if (e == ESP_OK) ESP_LOGI(TAG, "console password changed");
    else ESP_LOGE(TAG, "console password not saved: %s", esp_err_to_name(e));
    return e == ESP_OK;
}

bool app_settings_set_json(const char *json, size_t len, char *err, size_t err_cap)
{
    cJSON *o = cJSON_ParseWithLength(json, len);
    if (!cJSON_IsObject(o)) {
        cJSON_Delete(o);
        snprintf(err, err_cap, "not a JSON object");
        return false;
    }
    const cJSON *pw = cJSON_GetObjectItemCaseSensitive(o, "console_password");
    if (pw) {
        if (!cJSON_IsString(pw) || !pw_valid(pw->valuestring)) {
            cJSON_Delete(o);
            snprintf(err, err_cap, "console_password: 4..32 characters, no spaces");
            return false;
        }
        if (!pw_set(pw->valuestring)) {
            cJSON_Delete(o);
            snprintf(err, err_cap, "console_password not saved");
            return false;
        }
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    settings_t s = s_cur;
    int n = merge(&s, o);
    bool changed = memcmp(&s, &s_cur, sizeof(s)) != 0;
    s_cur = s;
    xSemaphoreGive(s_lock);
    cJSON_Delete(o);
    if (changed) {
        if (s_changed) s_changed();
        esp_timer_stop(s_save_timer);
        esp_timer_start_once(s_save_timer, SAVE_DELAY_US);
    }
    ESP_LOGI(TAG, "set: %d field%s%s", n, n == 1 ? "" : "s", changed ? "" : ", nothing changed");
    return true;
}

bool app_settings_password_ok(const char *pw)
{
    uint8_t blob[PW_SALT + DC_SHA256_LEN];
    size_t len = sizeof(blob);
    nvs_handle_t h;
    bool stored = false;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        stored = nvs_get_blob(h, NVS_KEY_PW, blob, &len) == ESP_OK && len == sizeof(blob);
        nvs_close(h);
    }
    if (!stored) return strcmp(pw, CONFIG_APP_CONSOLE_PASSWORD) == 0;
    uint8_t got[DC_SHA256_LEN];
    pw_hash(blob, pw, got);
    uint8_t diff = 0;                                   /* the same time for any password */
    for (int i = 0; i < DC_SHA256_LEN; i++) diff |= got[i] ^ blob[PW_SALT + i];
    return diff == 0;
}

size_t app_settings_json(char *out, size_t cap)
{
    settings_t s;
    app_settings_get(&s);
    return to_json(&s, out, cap);
}

void app_settings_on_change(settings_changed_fn fn)
{
    s_changed = fn;
}
