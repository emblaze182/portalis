#include "app_bell.h"

#include <stdatomic.h>
#include "app_call.h"
#include "app_settings.h"
#include "app_voice.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "bell";

#define TICK_MS 10

static atomic_int s_pressed;            /* bell_source_t bits held now */
static volatile int64_t s_start_us;     /* press began; 0: not held */
static volatile int s_hold_ms;          /* for this press */
static volatile bool s_rung;            /* this press has rung */

void app_bell_press(bell_source_t src)
{
    atomic_fetch_or(&s_pressed, src);
}

void app_bell_release(bell_source_t src)
{
    atomic_fetch_and(&s_pressed, ~src);
}

int app_bell_held_ms(int *hold_ms)
{
    int64_t start = s_start_us;
    if (!start || s_rung) return -1;
    if (hold_ms) *hold_ms = s_hold_ms;
    return (int)((esp_timer_get_time() - start) / 1000);
}

static void bell_task(void *arg)
{
    while (1) {
        int64_t now = esp_timer_get_time();
        int held = atomic_load(&s_pressed);
        if (held && !s_start_us) {                         /* a new press */
            settings_t s;
            app_settings_get(&s);
            s_hold_ms = s.ring_hold_ms;
            s_rung = false;
            s_start_us = now;
        }
        if (held && !s_rung && now - s_start_us >= (int64_t)s_hold_ms * 1000) {
            s_rung = true;
            ESP_LOGI(TAG, "held %d ms (%s): ring", s_hold_ms, held & BELL_BUTTON ? "button" : "screen");
            app_call_press();
        }
        if (!held && s_start_us) {
            if (!s_rung) ESP_LOGI(TAG, "released after %lld ms: no ring", (long long)((now - s_start_us) / 1000));
            s_start_us = 0;
        }
        /* An electric bell while held, until it rings or is let go; never
         * while talking, where it would disturb the voice. */
        app_voice_hold_ring(held && s_start_us && !s_rung && app_call_state() != CALL_TALKING);
        vTaskDelay(pdMS_TO_TICKS(TICK_MS));
    }
}

void app_bell_init(void)
{
    xTaskCreate(bell_task, "bell", 3072, NULL, 5, NULL);
}
