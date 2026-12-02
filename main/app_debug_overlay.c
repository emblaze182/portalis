#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "app_debug_overlay.h"
#include "app_headless.h"
#include "app_hw.h"
#include "bsp/esp-bsp.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lvgl.h"

#define PAD        4
#define N_LINES    (DEBUG_OVERLAY_STATUS_LINES + DEBUG_OVERLAY_LOG_LINES)
#define LINE_LEN   64
#define UPDATE_MS  250

static char s_lines[N_LINES][LINE_LEN];
static char s_shown[N_LINES][LINE_LEN];
static SemaphoreHandle_t s_text_lock;
static volatile bool s_dirty = true;
static lv_obj_t *s_labels[N_LINES];
static vprintf_like_t s_prev_vprintf;

/* --- text -------------------------------------------------------------- */

void debug_overlay_printf(int line, const char *fmt, ...)
{
    if (!app_hw_display()) {                           /* to the log */
        va_list ap;
        va_start(ap, fmt);
        headless_vprintf(line, fmt, ap);
        va_end(ap);
        return;
    }
    if (!s_text_lock || line < 0 || line >= DEBUG_OVERLAY_STATUS_LINES) {
        return;
    }
    char buf[LINE_LEN];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (xSemaphoreTake(s_text_lock, pdMS_TO_TICKS(20)) == pdTRUE) {
        strlcpy(s_lines[line], buf, LINE_LEN);
        s_dirty = true;
        xSemaphoreGive(s_text_lock);
    }
}

/* Keep the last log lines, without ANSI colour codes or the trailing newline. */
static int log_hook(const char *fmt, va_list ap)
{
    va_list copy;
    va_copy(copy, ap);
    char raw[96];
    vsnprintf(raw, sizeof(raw), fmt, copy);
    va_end(copy);

    char clean[LINE_LEN];
    size_t o = 0;
    for (const char *p = raw; *p && o < sizeof(clean) - 1; p++) {
        if (*p == '\033') {                  /* skip ESC [ ... m */
            while (*p && *p != 'm') {
                p++;
            }
            if (!*p) {
                break;
            }
            continue;
        }
        if (*p == '\n' || *p == '\r') {
            continue;
        }
        clean[o++] = *p;
    }
    clean[o] = '\0';

    if (o > 0 && s_text_lock && xSemaphoreTake(s_text_lock, 0) == pdTRUE) {
        for (int i = DEBUG_OVERLAY_STATUS_LINES; i < N_LINES - 1; i++) {
            memcpy(s_lines[i], s_lines[i + 1], LINE_LEN);
        }
        strlcpy(s_lines[N_LINES - 1], clean, LINE_LEN);
        s_dirty = true;
        xSemaphoreGive(s_text_lock);
    }
    return s_prev_vprintf(fmt, ap);
}

/* --- labels ------------------------------------------------------------ */

static lv_color_t line_color(const char *s, int idx)
{
    if (idx >= DEBUG_OVERLAY_STATUS_LINES) {
        if (s[0] == 'E') return lv_color_hex(0xFF5050);
        if (s[0] == 'W') return lv_color_hex(0xFFD040);
        return lv_color_hex(0xA0A0A0);
    }
    return lv_color_hex(0x60FF90);
}

/* LVGL timer: runs in the LVGL task with the display lock held. */
static void update(lv_timer_t *t)
{
    if (!s_dirty || xSemaphoreTake(s_text_lock, 0) != pdTRUE) {
        return;
    }
    char lines[N_LINES][LINE_LEN];
    memcpy(lines, s_lines, sizeof(lines));
    s_dirty = false;
    xSemaphoreGive(s_text_lock);
    for (int i = 0; i < N_LINES; i++) {
        if (strcmp(lines[i], s_shown[i]) == 0) {
            continue;                        /* redraw only what changed */
        }
        strlcpy(s_shown[i], lines[i], LINE_LEN);
        lv_label_set_text(s_labels[i], lines[i]);
        lv_obj_set_style_text_color(s_labels[i], line_color(lines[i], i), 0);
    }
}

/* --- sliding ----------------------------------------------------------- */

#define HANDLE_H  30
#define SLIDE_MS  250

static lv_obj_t *s_panel, *s_handle;
static bool s_open;

static void set_y(void *obj, int32_t y)
{
    lv_obj_set_y(obj, y);
}

static void slide(bool open)
{
    if (open == s_open) return;
    s_open = open;
    lv_anim_t a;
    lv_anim_init(&a);
    lv_anim_set_var(&a, s_panel);
    lv_anim_set_exec_cb(&a, set_y);
    lv_anim_set_values(&a, lv_obj_get_y_aligned(s_panel), open ? 0 : DEBUG_OVERLAY_H);
    lv_anim_set_duration(&a, SLIDE_MS);
    lv_anim_set_path_cb(&a, lv_anim_path_ease_out);
    lv_anim_start(&a);
    lv_label_set_text(s_handle, open ? LV_SYMBOL_DOWN "  debug  " LV_SYMBOL_DOWN : LV_SYMBOL_UP "  debug  " LV_SYMBOL_UP);
}

static void on_panel(lv_event_t *e)
{
    lv_event_code_t code = lv_event_get_code(e);
    if (code == LV_EVENT_GESTURE) {
        lv_dir_t dir = lv_indev_get_gesture_dir(lv_indev_active());
        if (dir == LV_DIR_TOP) slide(true);
        else if (dir == LV_DIR_BOTTOM) slide(false);
        lv_indev_wait_release(lv_indev_active());
    } else if (code == LV_EVENT_SHORT_CLICKED) {
        slide(!s_open);
    }
}

/* --- public ------------------------------------------------------------ */

esp_err_t debug_overlay_init(void)
{
    if (!app_hw_display()) return headless_init();
    s_text_lock = xSemaphoreCreateMutex();
    if (!s_text_lock) {
        return ESP_ERR_NO_MEM;
    }
    if (bsp_display_lock(1000) != ESP_OK) {
        return ESP_ERR_TIMEOUT;
    }
    /* Slides: hidden below the screen but for a handle strip; swipe
     * up or tap the handle to show it, swipe down or tap to hide it. */
    lv_obj_t *panel = lv_obj_create(lv_screen_active());
    s_panel = panel;
    lv_obj_remove_style_all(panel);
    lv_obj_set_size(panel, BSP_LCD_H_RES, DEBUG_OVERLAY_H + HANDLE_H);
    lv_obj_align(panel, LV_ALIGN_BOTTOM_MID, 0, DEBUG_OVERLAY_H);
    lv_obj_set_style_bg_color(panel, lv_color_hex(0x101418), 0);
    lv_obj_set_style_bg_opa(panel, LV_OPA_COVER, 0);
    lv_obj_remove_flag(panel, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_GESTURE_BUBBLE);
    lv_obj_add_flag(panel, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(panel, on_panel, LV_EVENT_ALL, NULL);
    s_handle = lv_label_create(panel);
    lv_obj_set_style_text_font(s_handle, &lv_font_montserrat_16, 0);
    lv_obj_set_style_text_color(s_handle, lv_color_hex(0x8899aa), 0);
    lv_obj_align(s_handle, LV_ALIGN_TOP_MID, 0, 6);
    lv_label_set_text(s_handle, LV_SYMBOL_UP "  debug  " LV_SYMBOL_UP);
    for (int i = 0; i < N_LINES; i++) {
        lv_obj_t *l = lv_label_create(panel);
        lv_obj_set_style_text_font(l, &lv_font_montserrat_16, 0);
        lv_label_set_long_mode(l, LV_LABEL_LONG_MODE_CLIP);
        lv_obj_set_width(l, BSP_LCD_H_RES - 2 * PAD);
        lv_obj_set_pos(l, PAD, HANDLE_H + PAD + i * DEBUG_OVERLAY_LINE_H);
        lv_label_set_text(l, "");
        s_labels[i] = l;
    }
    lv_timer_create(update, UPDATE_MS, NULL);
    bsp_display_unlock();

    s_prev_vprintf = esp_log_set_vprintf(log_hook);
    return ESP_OK;
}
