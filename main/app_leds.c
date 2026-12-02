#include "app_leds.h"

#include "driver/gpio.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

static const char *TAG = "leds";

#define YELLOW  CONFIG_APP_LED_YELLOW_GPIO
#define GREEN   CONFIG_APP_LED_GREEN_GPIO
#define STEP_MS 500     /* blinking: on and off this long */

static volatile call_state_t s_state = CALL_IDLE;
static volatile bool s_online;
static volatile bool s_cut_off;
static volatile bool s_test_failed;

void app_leds_set_cut_off(bool cut_off)
{
    s_cut_off = cut_off;
}

void app_leds_set_test_failed(bool failed)
{
    s_test_failed = failed;
}

void app_leds_set_call(call_state_t state, bool online)
{
    s_state = state;
    s_online = online;
}

static void set(int pin, bool on)
{
    if (pin >= 0) gpio_set_level((gpio_num_t)pin, on);
}

static void leds_task(void *arg)
{
    bool phase = false;
    int step = 0;
    while (1) {
        phase = !phase;
        step++;
        bool slow = (step / 2) & 1;                    /* changes every 1 s */
        bool y = false, g = false;
        if (!s_online || (s_cut_off && s_state == CALL_IDLE)) {
            y = phase;
            g = !phase;
        } else if (s_test_failed && s_state == CALL_IDLE) {
            y = slow;                                  /* 1 s in opposition */
            g = !slow;
        } else if (s_state == CALL_CALLING) {
            y = phase;
        } else if (s_state == CALL_RUNG) {
            y = true;
        } else if (s_state == CALL_TALKING) {
            g = true;
        }
        set(YELLOW, y);
        set(GREEN, g);
        vTaskDelay(pdMS_TO_TICKS(STEP_MS));
    }
}

esp_err_t app_leds_init(void)
{
    uint64_t mask = 0;
    if (YELLOW >= 0) mask |= 1ULL << (YELLOW >= 0 ? YELLOW : 0);
    if (GREEN >= 0) mask |= 1ULL << (GREEN >= 0 ? GREEN : 0);
    if (!mask) return ESP_OK;
    gpio_config_t c = { .pin_bit_mask = mask, .mode = GPIO_MODE_OUTPUT };
    esp_err_t e = gpio_config(&c);
    if (e != ESP_OK) return e;
    ESP_LOGI(TAG, "yellow on GPIO%d, green on GPIO%d", YELLOW, GREEN);
    return xTaskCreate(leds_task, "leds", 2048, NULL, 2, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}
