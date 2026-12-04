/*
 * net_time: the clock from the servers (see net_time.h and time_rules.h).
 * Uptime is esp_timer's; the system time (time(), gettimeofday) is set as
 * well, for whatever reads it. The floor is saved in flash when it has
 * risen by an hour or more, so a doorbell that reconnects often does not
 * wear the flash; a floor an hour old is still a time the clock is past.
 */
#include <inttypes.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>
#include "net_time.h"
#include "time_rules.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "nvs.h"

static const char *TAG = "net_time";

#define NVS_NS     "net_time"
#define NVS_FLOOR  "floor"
#define SAVE_STEP_MS (3600 * 1000LL)

static time_rules_t s_rules;
static int64_t s_saved_ms;
static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;

static int64_t up_ms(void) { return esp_timer_get_time() / 1000; }

static void text(int64_t ms, char *buf, size_t cap)
{
    time_t s = (time_t)(ms / 1000);
    struct tm tm;
    gmtime_r(&s, &tm);
    strftime(buf, cap, "%Y-%m-%d %H:%M:%S", &tm);
}

static void save_floor(int64_t floor_ms)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_set_i64(h, NVS_FLOOR, floor_ms) == ESP_OK && nvs_commit(h) == ESP_OK) s_saved_ms = floor_ms;
    nvs_close(h);
}

esp_err_t net_time_start(void)
{
    int64_t floor_ms = (int64_t)NET_BUILD_UNIX_S * 1000, saved = 0;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_i64(h, NVS_FLOOR, &saved) == ESP_OK && saved > floor_ms) floor_ms = saved;
        nvs_close(h);
    }
    s_saved_ms = saved;
    tr_init(&s_rules, floor_ms);
    char buf[24];
    text(floor_ms, buf, sizeof(buf));
    ESP_LOGI(TAG, "no time yet; floor %s UTC (%s)", buf, saved >= floor_ms ? "last agreed time" : "build time");
    return ESP_OK;
}

void net_time_offer(const char *source, int64_t unix_ms, uint32_t srtt_us)
{
    int64_t wall = unix_ms + srtt_us / 2000;           /* half the round trip */
    int64_t up = up_ms();
    taskENTER_CRITICAL(&s_lock);
    int64_t before = tr_now_ms(&s_rules, up);
    bool was_set = s_rules.set;
    int r = tr_offer(&s_rules, source, wall, up);
    bool agreed = s_rules.agreed;
    int64_t floor_ms = s_rules.floor_ms;
    taskEXIT_CRITICAL(&s_lock);

    struct timeval tv = { .tv_sec = wall / 1000, .tv_usec = (wall % 1000) * 1000 };
    settimeofday(&tv, NULL);
    char buf[24];
    text(wall, buf, sizeof(buf));
    if (!was_set || (r & (TR_NOW_AGREED | TR_DISAGREED)) || llabs(wall - before) > 1000) {
        ESP_LOGI(TAG, "time %s.%03d UTC from %s%s%s", buf, (int)(wall % 1000), source,
                 r & TR_NOW_AGREED ? ", agreed" : r & TR_DISAGREED ? ", not as our agreed clock: not agreed now" :
                 agreed ? ", agrees" : ", not agreed yet",
                 was_set ? "" : " (first)");
    }
    if ((r & TR_FLOOR_RAISED) && floor_ms - s_saved_ms >= SAVE_STEP_MS) {
        save_floor(floor_ms);
        ESP_LOGI(TAG, "floor saved: %s UTC", buf);
    }
}

bool net_time_is_synced(void)
{
    return s_rules.set;
}

bool net_time_is_agreed(void)
{
    return s_rules.agreed;
}

int64_t net_time_now_ms(void)
{
    int64_t up = up_ms();
    taskENTER_CRITICAL(&s_lock);
    int64_t now = tr_now_ms(&s_rules, up);
    taskEXIT_CRITICAL(&s_lock);
    return now;
}

int64_t net_time_check_ms(bool *floor_only)
{
    int64_t up = up_ms();
    taskENTER_CRITICAL(&s_lock);
    int64_t t = tr_check_ms(&s_rules, up, floor_only);
    taskEXIT_CRITICAL(&s_lock);
    return t;
}
