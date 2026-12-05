/*
 * The doorbell: call screen and debug panel on the display (setups with
 * one), the ring button (setups with one), the network, and the
 * standing session with the daphnis relay (started by the TLS test).
 *
 * The screen shows no camera image and the speaker plays no local echo:
 * video and voice are shown and played on the desk page only. The camera
 * helper (app_video.c, from Waveshare's example) stays for the H.264 stage.
 */
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include "bsp/esp-bsp.h"
#include "bsp/display.h"
#include "app_hw.h"
#include "app_button.h"
#include "app_leds.h"
#include "app_update.h"
#include "app_settings.h"
#include "app_bell.h"
#include "app_console.h"
#include "app_discovery.h"
#include "app_call.h"
#include "app_debug_overlay.h"
#include "app_net_test.h"
#include "app_session.h"
#include "app_backlight.h"
#include "app_ui.h"
#include "app_voice.h"
#include "app_desk_video.h"
#include "app_camera.h"
#include "dc_aes_sw.h"
#include "dc_selftest.h"
#include "esp_pm.h"

static const char *TAG = "app_main";

/* The settings that act at once: voice levels and brightness. */
static void apply_settings(void)
{
    settings_t s;
    app_settings_get(&s);
    app_voice_set_levels(s.speaker, s.mic);
    app_backlight_set_scale(s.brightness);
}

static void crypto_selftest_task(void *arg)
{
    char summary[48];
    int failures = dc_selftest_run(summary, sizeof(summary));
    debug_overlay_printf(9, "%s%s", summary, failures ? "  FAILURES" : "");
    vTaskDelete(NULL);
}

/* Power management (pass 3), only if CONFIG_PM_ENABLE is set: the CPU runs
 * at 40 MHz while nothing holds it up and at full speed while a lock is
 * held (the voice front end, a firmware download or install; drivers hold
 * their own). No light sleep: the network stays up. Off in every setup for
 * now: with a display the DSI driver holds full speed all the time, so
 * nothing is gained; a headless setup may try it. */
static void power_init(void)
{
#if CONFIG_PM_ENABLE
    esp_pm_config_t pm = {
        .max_freq_mhz = CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ,
        .min_freq_mhz = 40,
        .light_sleep_enable = false,
    };
    esp_err_t e = esp_pm_configure(&pm);
    if (e != ESP_OK) ESP_LOGW(TAG, "power management not configured: %s", esp_err_to_name(e));
#endif
}

void app_main(void)
{
    ESP_LOGI(TAG, "setup %s", CONFIG_APP_BOARD_NAME);
    dc_aes_sw_prepare();                       /* AES tables, before any task uses them */
    power_init();
    app_update_init();                         /* a new image must register in time */
    app_settings_init();                       /* before everything they set */
    app_hw_detect();                           /* display, camera, codec */
    if (app_hw_display()) {
        /* Double buffering in direct mode: LVGL draws straight into the frame
         * buffer; the default triple partial mode cost about 20% of a core for
         * the desk's pictures. */
        bsp_display_cfg_t dcfg = {
            .lv_adapter_cfg = ESP_LV_ADAPTER_DEFAULT_CONFIG(),
            .rotation = ESP_LV_ADAPTER_ROTATE_0,
            .tear_avoid_mode = ESP_LV_ADAPTER_TEAR_AVOID_MODE_DOUBLE_DIRECT,
        };
        /* Dark until the first screen is drawn (app_backlight_ready), so the
         * frame buffer's old content never shows at a start. */
        bsp_i2c_init();
        bsp_display_backlight_off();
        bsp_display_start_with_config(&dcfg);
        bsp_display_backlight_off();

        if (app_backlight_init() != ESP_OK) ESP_LOGW(TAG, "backlight control not available");
    }
    if (app_ui_init() != ESP_OK) {
        ESP_LOGE(TAG, "call screen init failed");
    }
    if (debug_overlay_init() != ESP_OK) {
        ESP_LOGE(TAG, "debug panel init failed");
    }
    app_call_init();
    app_bell_init();
    if (app_button_init() != ESP_OK) {
        ESP_LOGE(TAG, "ring button init failed");
    }
    if (app_leds_init() != ESP_OK) {
        ESP_LOGE(TAG, "LEDs init failed");
    }
    if (app_voice_init() != ESP_OK) {
        ESP_LOGE(TAG, "voice init failed");
    }
    apply_settings();
    app_settings_on_change(apply_settings);
    app_console_init();
    if (app_camera_init() != ESP_OK) {
        ESP_LOGE(TAG, "camera init failed");
    }
    if (app_desk_video_init() != ESP_OK) {
        ESP_LOGE(TAG, "desk video init failed");
    }

    xTaskCreate(crypto_selftest_task, "dc_selftest", 8192, NULL, 4, NULL);

    esp_err_t net_err = app_net_test_start();
    if (net_err != ESP_OK) {
        ESP_LOGE(TAG, "network start failed: %s", esp_err_to_name(net_err));
    }
    if (app_discovery_start() != ESP_OK) {      /* local relays */
        ESP_LOGE(TAG, "local relay discovery not started");
    }
    if (app_session_start() != ESP_OK) {
        ESP_LOGE(TAG, "session task not started");
    }
}
