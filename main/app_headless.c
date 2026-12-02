/*
 * Without a display (found at start) the debug panel's status lines
 * go to the log every STATUS_EVERY_S seconds, and a call state at once when
 * it changes. app_debug_overlay.c and app_ui.c hand over to these
 * functions; the backlight and the desk's pictures simply stay off.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "app_headless.h"
#include "app_debug_overlay.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

static const char *TAG = "status";

#define LINE_LEN        64
#define STATUS_EVERY_S  60

/* --- status lines (app_debug_overlay.h) -------------------------------- */

static char s_lines[DEBUG_OVERLAY_STATUS_LINES][LINE_LEN];
static SemaphoreHandle_t s_lock;

void headless_vprintf(int line, const char *fmt, va_list ap)
{
    if (!s_lock || line < 0 || line >= DEBUG_OVERLAY_STATUS_LINES) return;
    char buf[LINE_LEN];
    vsnprintf(buf, sizeof(buf), fmt, ap);
    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(20)) == pdTRUE) {
        strlcpy(s_lines[line], buf, LINE_LEN);
        xSemaphoreGive(s_lock);
    }
}

static void status_task(void *arg)
{
    char copy[DEBUG_OVERLAY_STATUS_LINES][LINE_LEN];
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(STATUS_EVERY_S * 1000));
        xSemaphoreTake(s_lock, portMAX_DELAY);
        memcpy(copy, s_lines, sizeof(copy));
        xSemaphoreGive(s_lock);
        for (int i = 0; i < DEBUG_OVERLAY_STATUS_LINES; i++) {
            if (copy[i][0]) ESP_LOGI(TAG, "%s", copy[i]);
        }
    }
}

esp_err_t headless_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) return ESP_ERR_NO_MEM;
    return xTaskCreate(status_task, "status", 3072, NULL, 1, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}

/* --- call states ----------------------------------------------------- */

void headless_set_call(call_state_t state, bool online)
{
    static int last_state = -1, last_online = -1;
    if ((int)state == last_state && (int)online == last_online) return;
    last_state = state;
    last_online = online;
    static const char *names[] = { "idle", "calling", "rung", "talking" };
    ESP_LOGI("call", "%s%s", state <= CALL_TALKING ? names[state] : "?", online ? "" : " (offline)");
}
