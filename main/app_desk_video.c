/*
 * Pictures from the desk. JPEG objects arrive in pieces on the MoQT
 * task and are collected in one of three input buffers; a decode task takes
 * the newest complete one (older ones are dropped, so the picture never
 * lags), decodes it with the JPEG hardware into one of two RGB565 buffers
 * and hands that to an LVGL image at the top of the screen.
 */
#include "app_desk_video.h"
#include "app_hw.h"

#include <string.h>
#include "bsp/display.h"
#include "bsp/esp-bsp.h"
#include "driver/jpeg_decode.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lvgl.h"
#include "misc/cache/instance/lv_image_cache.h"

static const char *TAG = "desk_video";

#define IN_CAP     (160 * 1024)      /* one JPEG; the page sends about 20 to 60 KB */
#define IN_BUFS    3
#define MAX_W      BSP_LCD_H_RES     /* 480 */
#define MAX_H      320               /* the room between the status text and the debug handle */
#define PIC_Y      456               /* below "Press to ring" */
#define OUT_CAP    (MAX_W * MAX_H * 2)

static uint8_t *s_in[IN_BUFS];
static size_t s_in_len[IN_BUFS];
static int s_fill = 0, s_pending = -1, s_busy = -1;
static bool s_fill_ok;               /* the current object arrived from its start */
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

static uint8_t *s_out[2];
static size_t s_out_cap;
static int s_back;
static jpeg_decoder_handle_t s_dec;
static TaskHandle_t s_task;
static lv_obj_t *s_img;
static lv_obj_t *s_logo;             /* shown in the picture area while there is no picture */
extern const lv_image_dsc_t logo_portalis;
static lv_image_dsc_t s_dsc[2];
static volatile bool s_on;
static desk_video_stats_t s_stats;

static int free_index(void)
{
    for (int i = 0; i < IN_BUFS; i++) {
        if (i != s_pending && i != s_busy && i != s_fill) return i;
    }
    return s_fill;
}

void app_desk_video_part(uint64_t group, size_t total, size_t offset, const uint8_t *d, size_t n)
{
    (void)group;
    if (!s_task) return;
    if (offset == 0) {
        s_in_len[s_fill] = 0;
        s_fill_ok = total <= IN_CAP;
        if (!s_fill_ok) s_stats.dropped++;
    }
    if (!s_fill_ok) return;
    if (offset != s_in_len[s_fill]) {                  /* a gap: should not happen on a stream */
        s_fill_ok = false;
        s_stats.bad++;
        return;
    }
    memcpy(s_in[s_fill] + offset, d, n);
    s_in_len[s_fill] = offset + n;
    if (offset + n < total) return;
    s_stats.received++;
    s_stats.bytes += total;
    portENTER_CRITICAL(&s_mux);
    if (s_pending >= 0) s_stats.dropped++;             /* the decoder had not taken it yet */
    s_pending = s_fill;
    s_on = true;
    s_fill = free_index();
    portEXIT_CRITICAL(&s_mux);
    s_fill_ok = false;
    xTaskNotifyGive(s_task);
}

static void show(int buf, uint32_t w, uint32_t h, uint32_t stride_px)
{
    lv_image_dsc_t *dsc = &s_dsc[buf];
    memset(dsc, 0, sizeof(*dsc));
    dsc->header.magic = LV_IMAGE_HEADER_MAGIC;
    dsc->header.cf = LV_COLOR_FORMAT_RGB565;
    dsc->header.w = w;
    dsc->header.h = h;
    dsc->header.stride = stride_px * 2;
    dsc->data_size = stride_px * 2 * h;
    dsc->data = s_out[buf];
    if (bsp_display_lock(200) != ESP_OK) return;
    if (s_on) {
        lv_obj_set_pos(s_img, (BSP_LCD_H_RES - (int32_t)w) / 2, PIC_Y);
        lv_image_cache_drop(dsc);
        lv_image_set_src(s_img, dsc);
        lv_obj_remove_flag(s_img, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(s_logo, LV_OBJ_FLAG_HIDDEN);
    }
    bsp_display_unlock();
}

static void decode_task(void *arg)
{
    jpeg_decode_cfg_t cfg = {
        .output_format = JPEG_DECODE_OUT_FORMAT_RGB565,
        .rgb_order = JPEG_DEC_RGB_ELEMENT_ORDER_BGR,
        .conv_std = JPEG_YUV_RGB_CONV_STD_BT601,
    };
    while (1) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        portENTER_CRITICAL(&s_mux);
        int b = s_pending;
        s_pending = -1;
        s_busy = b;
        portEXIT_CRITICAL(&s_mux);
        if (b < 0) continue;
        jpeg_decode_picture_info_t info;
        bool ok = jpeg_decoder_get_info(s_in[b], s_in_len[b], &info) == ESP_OK &&
                  info.width > 0 && info.width <= MAX_W && info.height > 0 && info.height <= MAX_H;
        uint32_t out_len = 0;
        int64_t t0 = esp_timer_get_time();
        if (ok) {
            ok = jpeg_decoder_process(s_dec, &cfg, s_in[b], s_in_len[b], s_out[s_back], s_out_cap, &out_len) == ESP_OK;
        }
        s_stats.decode_us = (uint32_t)(esp_timer_get_time() - t0);
        portENTER_CRITICAL(&s_mux);
        s_busy = -1;
        portEXIT_CRITICAL(&s_mux);
        if (!ok) {
            s_stats.bad++;
            continue;
        }
        /* The decoder writes whole blocks: rows are as wide as the width
         * rounded up to 16 pixels. */
        uint32_t stride = (info.width + 15) & ~15u;
        show(s_back, info.width, info.height, stride);
        s_stats.shown++;
        s_back ^= 1;
    }
}

void app_desk_video_stop(void)
{
    if (!s_img || !s_on) return;
    s_on = false;
    if (bsp_display_lock(500) != ESP_OK) return;
    lv_obj_add_flag(s_img, LV_OBJ_FLAG_HIDDEN);
    lv_obj_remove_flag(s_logo, LV_OBJ_FLAG_HIDDEN);
    bsp_display_unlock();
    ESP_LOGI(TAG, "call over: %lu received, %lu shown, %lu dropped, %lu bad, %lu KB",
             (unsigned long)s_stats.received, (unsigned long)s_stats.shown, (unsigned long)s_stats.dropped,
             (unsigned long)s_stats.bad, (unsigned long)(s_stats.bytes / 1024));
}

void app_desk_video_get_stats(desk_video_stats_t *s)
{
    *s = s_stats;
}

esp_err_t app_desk_video_init(void)
{
    if (!app_hw_display()) return ESP_OK;              /* no screen: pictures are not taken */
    jpeg_decode_engine_cfg_t ecfg = { .timeout_ms = 100 };
    ESP_RETURN_ON_ERROR(jpeg_new_decoder_engine(&ecfg, &s_dec), TAG, "decoder");
    jpeg_decode_memory_alloc_cfg_t in_cfg = { .buffer_direction = JPEG_DEC_ALLOC_INPUT_BUFFER };
    jpeg_decode_memory_alloc_cfg_t out_cfg = { .buffer_direction = JPEG_DEC_ALLOC_OUTPUT_BUFFER };
    size_t got;
    for (int i = 0; i < IN_BUFS; i++) {
        s_in[i] = jpeg_alloc_decoder_mem(IN_CAP, &in_cfg, &got);
        if (!s_in[i]) return ESP_ERR_NO_MEM;
    }
    for (int i = 0; i < 2; i++) {
        s_out[i] = jpeg_alloc_decoder_mem(OUT_CAP, &out_cfg, &s_out_cap);
        if (!s_out[i]) return ESP_ERR_NO_MEM;
    }
    if (bsp_display_lock(1000) != ESP_OK) return ESP_ERR_TIMEOUT;
    /* Below the status text, behind the debug panel. */
    s_img = lv_image_create(lv_screen_active());
    lv_obj_set_pos(s_img, 0, PIC_Y);
    lv_obj_move_background(s_img);                     /* the debug panel slides over it */
    /* LVGL hands an image to the 2D hardware (PPA) only if it is not fully
     * opaque; 253 of 255 is not visible, and keeps the CPU out. */
    lv_obj_set_style_image_opa(s_img, LV_OPA_MAX, 0);
    lv_obj_add_flag(s_img, LV_OBJ_FLAG_HIDDEN);
    /* The idle logo in the same place, below the picture. Opaque
     * and static: drawn only when that area changes. */
    s_logo = lv_image_create(lv_screen_active());
    lv_image_set_src(s_logo, &logo_portalis);
    lv_obj_set_pos(s_logo, (BSP_LCD_H_RES - logo_portalis.header.w) / 2, PIC_Y);
    lv_obj_move_background(s_logo);
    bsp_display_unlock();
    /* Core 1, below the camera and voice capture: a late picture is fine. */
    if (xTaskCreatePinnedToCore(decode_task, "desk_video", 4096, NULL, 4, &s_task, 1) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
