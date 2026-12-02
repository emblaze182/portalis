/*
 * Screen brightness from the ambient light.
 *
 * The light value is the picture's mean brightness divided by the sensor's
 * exposure (lines x gain), so it does not depend on the camera's automatic
 * exposure. Measured on the doorbell: about 0.008 in an evening room, 0
 * with the lens covered or the light off, about 2 under a torch. It is
 * taken as the median of the last 10 readings on a log scale (about 10 s:
 * a face in front of the camera, passing headlights, the exposure hunting or
 * a reading taken while the sensor changed its exposure do not count; the
 * mean let such spikes brighten the screen), mapped between DARK and
 * BRIGHT to the display's own steps, 7..255 (3..100%), and scaled by the
 * brightness setting, the lowest step too (at 45% the dark gives 3,
 * not 7; never below 1). The backlight moves one step every 20 ms toward
 * that, so changes fade, finely at the dark end.
 *
 * The backlight is set over I2C (the display's controller at 0x45,
 * register 0x96, 0..255), on the bus the BSP shares with the codec, the
 * touch controller and the camera.
 */
#include "app_backlight.h"
#include "app_hw.h"

#include <math.h>
#include "bsp/esp-bsp.h"
#include "driver/i2c_master.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"

static const char *TAG = "backlight";

/* In the display's steps, 0..255 (in whole percent the dark end was
 * coarse, and the brightness setting could not go below 3%). */
#define BL_MIN        7           /* in the dark at brightness 100: 3% */
#define BL_FLOOR      1           /* the lowest any setting gives: never off by itself */
#define BL_MAX        255         /* in bright light */
#define LIGHT_DARK    0.002f      /* at or below: BL_MIN (was 0.0005; a dull hallway 0.0013 gave 16% at brightness 45) */
#define LIGHT_BRIGHT  1.0f        /* at or above: BL_MAX (was 0.05; dim room 0.003 -> 25%) */
#define WINDOW        10          /* readings come once a second: about 10 s */
#define HYSTERESIS    20          /* steps (8%) the level must move to change the target */
#define FADE_MS       20          /* one step per tick: 0..255 in about 5 s */
#define TOUCH_US      (30 * 1000000LL)
#define BL_START      128         /* at a start, until the first light reading */
#define READY_DELAY_MS 100        /* the drawn frame reaches the panel first */

static i2c_master_dev_handle_t s_dev;
static SemaphoreHandle_t s_lock;         /* write_level from the fade task and app_backlight_dark */
static volatile int s_target = BL_START; /* from the light */
static volatile bool s_ready;            /* the first screen is drawn */
static volatile bool s_dark;             /* off, at once (app_backlight_dark) */
static volatile int64_t s_touch_until;
static int s_now = -1;                   /* what the backlight is set to, 0..255 */
static float s_win[WINDOW];               /* the last readings, log10 */
static int s_win_n, s_win_at;
static volatile int s_scale = 100;       /* % of what the light gives */

static void write_level(int v)
{
    uint8_t d[2] = { 0x96, (uint8_t)v };
    if (s_lock) xSemaphoreTake(s_lock, portMAX_DELAY);
    if (i2c_master_transmit(s_dev, d, sizeof(d), 50) != ESP_OK) ESP_LOGW(TAG, "set %d failed", v);
    s_now = v;
    if (s_lock) xSemaphoreGive(s_lock);
}

/* The window's readings sorted: lowest, median, highest (log10). */
static int sorted(float *out)
{
    int n = s_win_n;
    for (int i = 0; i < n; i++) out[i] = s_win[i];
    for (int i = 1; i < n; i++) {                      /* insertion sort, 10 values */
        float v = out[i];
        int j = i - 1;
        while (j >= 0 && out[j] > v) { out[j + 1] = out[j]; j--; }
        out[j + 1] = v;
    }
    return n;
}

static float s_median_log = -5.0f;

void app_backlight_ambient(float light)
{
    float lg = log10f(light + 1e-5f);                  /* 0 (dark) -> -5 */
    s_win[s_win_at] = lg;
    s_win_at = (s_win_at + 1) % WINDOW;
    if (s_win_n < WINDOW) s_win_n++;
    float v[WINDOW];
    int n = sorted(v);
    s_median_log = n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
    float lo = log10f(LIGHT_DARK), hi = log10f(LIGHT_BRIGHT);
    float f = (s_median_log - lo) / (hi - lo);
    if (f < 0) f = 0;
    if (f > 1) f = 1;
    /* the brightness setting scales the whole range, the dark end too */
    float level = (BL_MIN + f * (BL_MAX - BL_MIN)) * (float)s_scale / 100.0f;
    int want = (int)lroundf(level);
    if (want < BL_FLOOR) want = BL_FLOOR;
    if (want > BL_MAX) want = BL_MAX;
    /* Full range at the ends, a step of HYSTERESIS in between. */
    if (abs(want - s_target) >= HYSTERESIS || f == 0 || f == 1) s_target = want;
}

void app_backlight_light_stats(float *low, float *median, float *high)
{
    float v[WINDOW];
    int n = sorted(v);
    *low = n ? powf(10, v[0]) : 0;
    *median = n ? powf(10, s_median_log) : 0;
    *high = n ? powf(10, v[n - 1]) : 0;
}

void app_backlight_touch(void)
{
    s_touch_until = esp_timer_get_time() + TOUCH_US;
}

int app_backlight_percent(void)
{
    return s_now < 0 ? s_now : (s_now * 100 + 127) / 255;
}

int app_backlight_level(void)
{
    return s_now;
}

static void fade_task(void *arg)
{
    for (int ms = 0; !s_ready && ms < 5000; ms += 20) vTaskDelay(pdMS_TO_TICKS(20));   /* on anyway after 5 s */
    vTaskDelay(pdMS_TO_TICKS(READY_DELAY_MS));
    write_level(esp_timer_get_time() < s_touch_until ? BL_MAX : s_target);    /* on at once, no fade */
    bool was_dark = false;
    while (1) {
        int want = esp_timer_get_time() < s_touch_until ? BL_MAX : s_target;
        if (s_dark) {
            if (s_now != 0) write_level(0);          /* app_backlight_dark did it already */
        } else if (was_dark) {
            if (s_now != want) write_level(want);
        } else if (s_now != want) {
            write_level(s_now + (want > s_now ? 1 : -1));
        }
        was_dark = s_dark;
        vTaskDelay(pdMS_TO_TICKS(FADE_MS));
    }
}

esp_err_t app_backlight_init(void)
{
    if (!app_hw_display()) return ESP_OK;              /* none */
    i2c_device_config_t c = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = 0x45,
        .scl_speed_hz = 100000,
    };
    s_lock = xSemaphoreCreateMutex();
    esp_err_t e = i2c_master_bus_add_device(bsp_i2c_get_handle(), &c, &s_dev);
    if (e != ESP_OK) return e;
    write_level(0);                                  /* dark until app_backlight_ready */
    return xTaskCreatePinnedToCore(fade_task, "backlight", 3072, NULL, 2, NULL, 1) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}

void app_backlight_dark(bool dark)
{
    /* Set here at once, by the caller: the fade task runs at a low priority
     * and waited 9 s for its turn while the update wrote flash. */
    s_dark = dark;
    if (!s_dev) return;
    int want = dark ? 0 : esp_timer_get_time() < s_touch_until ? BL_MAX : s_target;
    write_level(want);
    if (dark) ESP_LOGI(TAG, "off (dark)");
    else ESP_LOGI(TAG, "back at %d of 255", want);
}

int app_backlight_dark_now(void)
{
    return s_dark && s_now == 0;
}

void app_backlight_ready(void)
{
    s_ready = true;
}

void app_backlight_set_scale(int percent)
{
    s_scale = percent;
}
