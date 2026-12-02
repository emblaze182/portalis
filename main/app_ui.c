#include <stdio.h>
#include "app_debug_overlay.h"
#include "app_ui.h"
#include "app_backlight.h"
#include "app_headless.h"
#include "app_hw.h"
#include "app_bell.h"
#include "bsp/esp-bsp.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "ui";
#include "lvgl.h"
#include "sdkconfig.h"


#define UPDATE_MS   50
#define BLINK_MS    1000    /* not connected: the two symbols take turns */
/* The button pulses (fades toward the background and back) until answered:
 * deeper and quicker while the ring waits for a desk, shallower and slower
 * once a desk confirmed it. Time is for each way. */
#define PULSE_MS        800     /* waiting for a desk */
#define PULSE_MIX       140     /* how far it fades, of 255: to about 45% */
#define PULSE_RUNG_MS   1500    /* a desk confirmed */
#define PULSE_RUNG_MIX  51      /* to about 80% */
#define COL_BUTTON  0xF4F4F4

/* Layout, in screen coordinates (480 x 800); the debug panel is below. */
#define SYM_D       96
#define SYM_Y       20
#define SYM_X_SENT  (BSP_LCD_H_RES / 2 - 90)     /* centres */
#define SYM_X_SPEAK (BSP_LCD_H_RES / 2 + 90)
#define BTN_D       200
#define BTN_CY      292
#define TEXT_Y      408
#define UP_TEXT_Y   436     /* firmware update, above the debug panel */
#define UP_BAR_Y    458
#define UP_BAR_W    360

#define COL_BG      0x1A1E24
#define COL_YELLOW  0xFFC400
#define COL_GREEN   0x1FA84A

typedef struct {
    lv_obj_t *circle, *icon;
    bool image;                         /* icon is an A8 image, else a symbol font label */
    uint32_t on_fill, on_icon;
} symbol_t;

/* The green speak symbol: two heads across a slash
 * (tools/speak). */
extern const lv_image_dsc_t sym_speak;

static symbol_t s_sent, s_speak;
static lv_obj_t *s_button, *s_status, *s_arc;
static lv_obj_t *s_up_text, *s_up_bar;  /* firmware update */
static char s_up_want[64];
static volatile int s_up_percent = -1;  /* -1: hidden */
static volatile bool s_up_dirty;
static volatile bool s_dark_want, s_dark_shown;
static lv_obj_t *s_dark_cover;

static volatile call_state_t s_state = CALL_IDLE;
static volatile bool s_online;
static volatile bool s_dirty = true;
static bool s_arc_shown;                /* a hold is shown (app_bell) */
static int s_blink = -1;                /* phase shown, -1 = not blinking */
static int s_pulse;                     /* 0 none, 1 waiting for a desk, 2 rung */

static volatile bool s_cut_off;
static volatile bool s_test_failed;

void app_ui_set_cut_off(bool cut_off)
{
    s_cut_off = cut_off;
    s_dirty = true;
}

void app_ui_set_test_failed(bool failed)
{
    s_test_failed = failed;
    s_dirty = true;
}

void app_ui_set_dark(bool dark)
{
    if (!app_hw_display()) return;
    s_dark_shown = false;
    s_dark_want = dark;
    app_backlight_dark(dark);
}

bool app_ui_dark(void)
{
    if (!app_hw_display()) return true;
    return s_dark_shown && app_backlight_dark_now();
}

void app_ui_before_restart(void)
{
    /* The backlight lives in the panel's controller and keeps its level
     * through a soft restart: off first, or the panel shows its start-up
     * at full light. */
    if (!app_hw_display()) return;
    app_ui_set_dark(true);
    for (int ms = 0; !app_ui_dark() && ms < 500; ms += 20) vTaskDelay(pdMS_TO_TICKS(20));
}

void app_ui_set_update(const char *text, int percent)
{
    if (text) snprintf(s_up_want, sizeof(s_up_want), "%s", text);
    s_up_percent = text ? (percent < 0 ? 0 : percent > 100 ? 100 : percent) : -1;
    s_up_dirty = true;
}

void app_ui_set_call(call_state_t state, bool online)
{
    if (!app_hw_display()) headless_set_call(state, online);
    s_state = state;
    s_online = online;
    s_dirty = true;
}

/* --- building ---------------------------------------------------------- */

static lv_obj_t *round_obj(lv_obj_t *parent, int d)
{
    lv_obj_t *o = lv_obj_create(parent);
    lv_obj_remove_style_all(o);
    lv_obj_set_size(o, d, d);
    lv_obj_set_style_radius(o, LV_RADIUS_CIRCLE, 0);
    lv_obj_set_style_bg_opa(o, LV_OPA_COVER, 0);
    lv_obj_remove_flag(o, LV_OBJ_FLAG_SCROLLABLE);
    return o;
}

static lv_obj_t *label(lv_obj_t *parent, const char *text, const lv_font_t *font, uint32_t color)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, text);
    lv_obj_set_style_text_font(l, font, 0);
    lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
    return l;
}

/* `icon`: a symbol font character, or NULL and `image` (A8, recoloured). */
static void make_symbol(symbol_t *s, int cx, const char *icon, const lv_image_dsc_t *image,
                        const char *caption, uint32_t on_fill, uint32_t on_icon)
{
    lv_obj_t *scr = lv_screen_active();
    s->circle = round_obj(scr, SYM_D);
    lv_obj_set_pos(s->circle, cx - SYM_D / 2, SYM_Y);
    lv_obj_remove_flag(s->circle, LV_OBJ_FLAG_CLICKABLE);
    s->image = icon == NULL;
    if (s->image) {
        s->icon = lv_image_create(s->circle);
        lv_image_set_src(s->icon, image);
        lv_obj_set_style_image_recolor_opa(s->icon, LV_OPA_COVER, 0);
    } else {
        s->icon = label(s->circle, icon, &lv_font_montserrat_48, 0x8A8A8A);
    }
    lv_obj_center(s->icon);
    lv_obj_t *c = label(scr, caption, &lv_font_montserrat_20, 0xE0E0E0);
    lv_obj_set_width(c, 160);
    lv_obj_set_style_text_align(c, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_pos(c, cx - 80, SYM_Y + SYM_D + 8);
    s->on_fill = on_fill;
    s->on_icon = on_icon;
}

static void show_symbol(symbol_t *s, bool on)
{
    lv_obj_set_style_bg_color(s->circle, lv_color_hex(on ? s->on_fill : 0x2A2F36), 0);
    lv_obj_set_style_border_color(s->circle, lv_color_hex(on ? 0xFFFFFF : 0x50565E), 0);
    lv_obj_set_style_border_width(s->circle, on ? 3 : 2, 0);
    lv_color_t icon = lv_color_hex(on ? s->on_icon : 0x6A707A);
    if (s->image) lv_obj_set_style_image_recolor(s->icon, icon, 0);
    else lv_obj_set_style_text_color(s->icon, icon, 0);
}

/* --- updating ---------------------------------------------------------- */

/* The bell is held (on the screen or by the ring button): the arc
 * fills until it rings. */
static void hold_tick(void)
{
    int hold = 0;
    int held = app_bell_held_ms(&hold);
    bool show = held >= 0;
    if (show) {
        lv_arc_set_range(s_arc, 0, hold > 0 ? hold : 1);
        lv_arc_set_value(s_arc, held >= hold ? hold : held);
    }
    if (show != s_arc_shown) {
        s_arc_shown = show;
        if (show) lv_obj_remove_flag(s_arc, LV_OBJ_FLAG_HIDDEN);
        else lv_obj_add_flag(s_arc, LV_OBJ_FLAG_HIDDEN);
        s_dirty = true;
    }
}

/* The button fades partly toward the background and back while the ring
 * waits for a desk. Eased both ways, so the 15 frames a second of
 * the screen show a smooth swell, not steps. */
static void pulse_exec(void *obj, int32_t v)
{
    lv_obj_set_style_bg_color(obj, lv_color_mix(lv_color_hex(COL_BG), lv_color_hex(COL_BUTTON), (uint8_t)v), 0);
}

static void set_pulse(int mode)
{
    if (mode == s_pulse) return;
    s_pulse = mode;
    lv_anim_delete(s_button, pulse_exec);
    lv_obj_set_style_bg_color(s_button, lv_color_hex(COL_BUTTON), 0);
    if (!mode) return;
    uint32_t ms = mode == 1 ? PULSE_MS : PULSE_RUNG_MS;
    lv_anim_t a;
    lv_anim_init(&a);
    lv_anim_set_var(&a, s_button);
    lv_anim_set_exec_cb(&a, pulse_exec);
    lv_anim_set_values(&a, 0, mode == 1 ? PULSE_MIX : PULSE_RUNG_MIX);
    lv_anim_set_duration(&a, ms);
    lv_anim_set_reverse_duration(&a, ms);
    lv_anim_set_repeat_count(&a, LV_ANIM_REPEAT_INFINITE);
    lv_anim_set_path_cb(&a, lv_anim_path_ease_in_out);
    lv_anim_start(&a);
}

/* LVGL timer: runs in the LVGL task with the display lock held. */
static void update(lv_timer_t *t)
{
    hold_tick();
    /* Black over everything while flash is erased; "shown" one
     * timer step after it was drawn. */
    bool covered = !lv_obj_has_flag(s_dark_cover, LV_OBJ_FLAG_HIDDEN);
    if (s_dark_want && covered) s_dark_shown = true;
    if (s_dark_want != covered) {
        if (s_dark_want) lv_obj_remove_flag(s_dark_cover, LV_OBJ_FLAG_HIDDEN);
        else lv_obj_add_flag(s_dark_cover, LV_OBJ_FLAG_HIDDEN);
        ESP_LOGI(TAG, "black cover %s", s_dark_want ? "on" : "off");
    }
    if (s_up_dirty) {
        s_up_dirty = false;
        int p = s_up_percent;
        if (p < 0) {
            lv_obj_add_flag(s_up_text, LV_OBJ_FLAG_HIDDEN);
            lv_obj_add_flag(s_up_bar, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_label_set_text(s_up_text, s_up_want);
            lv_bar_set_value(s_up_bar, p, LV_ANIM_OFF);
            lv_obj_remove_flag(s_up_text, LV_OBJ_FLAG_HIDDEN);
            lv_obj_remove_flag(s_up_bar, LV_OBJ_FLAG_HIDDEN);
        }
    }
    call_state_t st = s_state;
    bool cut_off = s_cut_off && st == CALL_IDLE;    /* in a call: the call counts */
    bool online = s_online && !cut_off;

    /* Not connected, or the test calls fail: the bell and speak
     * symbols take turns, 1 s each. */
    bool test_failed = s_test_failed && st == CALL_IDLE;
    int blink = online && !test_failed ? -1 : (int)((lv_tick_get() / BLINK_MS) & 1);
    if (blink != s_blink) {
        s_blink = blink;
        s_dirty = true;
    }
    if (!s_dirty) return;
    s_dirty = false;

    if (blink >= 0) {
        show_symbol(&s_sent, blink == 0);
        show_symbol(&s_speak, blink == 1);
    } else {
        show_symbol(&s_sent, st != CALL_IDLE);     /* the call is under way */
        show_symbol(&s_speak, st == CALL_TALKING);
    }
    /* Yellow only once a desk has confirmed the ring (`ringing`). */
    lv_obj_set_style_border_color(s_button, lv_color_hex(st == CALL_RUNG || st == CALL_TALKING ? COL_YELLOW
                                                          : st == CALL_CALLING ? 0xFFFFFF : 0x707070), 0);
    lv_obj_set_style_bg_opa(s_button, online || st != CALL_IDLE ? LV_OPA_COVER : LV_OPA_70, 0);
    set_pulse(st == CALL_CALLING ? 1 : st == CALL_RUNG ? 2 : 0);

    const char *what;
    switch (st) {
    case CALL_IDLE: what = cut_off ? "No connection to the operators" : !online ? "Connecting..."
                         : test_failed ? "Test call failed - press to ring" : "Press to ring"; break;
    case CALL_CALLING: what = online ? "Calling..." : "Calling... (connecting)"; break;
    case CALL_RUNG: what = "Call received, please wait"; break;
    default: what = "Speak now"; break;
    }
    if (s_arc_shown) what = "Keep pressing...";
    lv_label_set_text(s_status, what);
}

/* The bell rings after a hold (app_bell), against touches by chance. */
static void on_button(lv_event_t *e)
{
    lv_event_code_t code = lv_event_get_code(e);
    if (code == LV_EVENT_PRESSED) app_bell_press(BELL_SCREEN);
    else if (code == LV_EVENT_RELEASED || code == LV_EVENT_PRESS_LOST) app_bell_release(BELL_SCREEN);
}

static void on_touch(lv_event_t *e)
{
    app_backlight_touch();
}

/* The first refresh after the screen was built: it is drawn, the backlight
 * may come on. */
static void on_refr_ready(lv_event_t *e)
{
    static bool once;
    if (once) return;
    once = true;
    app_backlight_ready();
}

/* --- public ------------------------------------------------------------ */

esp_err_t app_ui_init(void)
{
    if (!app_hw_display()) return ESP_OK;
    if (bsp_display_lock(1000) != ESP_OK) return ESP_ERR_TIMEOUT;
    lv_obj_t *scr = lv_screen_active();
    lv_obj_set_style_bg_color(scr, lv_color_hex(COL_BG), 0);
    lv_obj_set_style_bg_opa(scr, LV_OPA_COVER, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);

    make_symbol(&s_sent, SYM_X_SENT, LV_SYMBOL_BELL, NULL, "Call sent", COL_YELLOW, 0x202020);
    make_symbol(&s_speak, SYM_X_SPEAK, NULL, &sym_speak, "Speak", COL_GREEN, 0xFFFFFF);

    /* Fills (white) while the bell is held (HOLD_MS). */
    s_arc = lv_arc_create(scr);
    lv_obj_set_size(s_arc, BTN_D + 36, BTN_D + 36);
    lv_obj_set_pos(s_arc, BSP_LCD_H_RES / 2 - (BTN_D + 36) / 2, BTN_CY - (BTN_D + 36) / 2);
    lv_arc_set_rotation(s_arc, 270);
    lv_arc_set_bg_angles(s_arc, 0, 360);
    lv_obj_remove_style(s_arc, NULL, LV_PART_KNOB);
    lv_obj_remove_flag(s_arc, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_style_arc_width(s_arc, 10, LV_PART_MAIN);
    lv_obj_set_style_arc_width(s_arc, 10, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(s_arc, lv_color_hex(0x2A2F36), LV_PART_MAIN);
    lv_obj_set_style_arc_color(s_arc, lv_color_hex(0xFFFFFF), LV_PART_INDICATOR);   /* yellow is for the desk's answer */
    lv_obj_add_flag(s_arc, LV_OBJ_FLAG_HIDDEN);

    s_button = round_obj(scr, BTN_D);
    lv_obj_set_pos(s_button, BSP_LCD_H_RES / 2 - BTN_D / 2, BTN_CY - BTN_D / 2);
    lv_obj_add_flag(s_button, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_style_bg_color(s_button, lv_color_hex(COL_BUTTON), 0);
    lv_obj_set_style_bg_color(s_button, lv_color_hex(0xB8B8B8), LV_STATE_PRESSED);
    lv_obj_set_style_border_width(s_button, 6, 0);
    lv_obj_add_event_cb(s_button, on_button, LV_EVENT_ALL, NULL);
    lv_obj_t *bell = label(s_button, LV_SYMBOL_BELL, &lv_font_montserrat_48, 0x303030);
    lv_obj_align(bell, LV_ALIGN_CENTER, 0, -26);
    lv_obj_t *ring = label(s_button, "RING", &lv_font_montserrat_28, 0x303030);
    lv_obj_align(ring, LV_ALIGN_CENTER, 0, 34);

    s_status = label(scr, "", &lv_font_montserrat_28, 0xFFFFFF);
    lv_obj_set_width(s_status, BSP_LCD_H_RES);
    lv_obj_set_style_text_align(s_status, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_pos(s_status, 0, TEXT_Y);

    /* Firmware update: a line of text and a thin bar below the status. */
    s_up_text = label(scr, "", &lv_font_montserrat_16, 0xB0B6BE);
    lv_obj_set_width(s_up_text, BSP_LCD_H_RES);
    lv_obj_set_style_text_align(s_up_text, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_pos(s_up_text, 0, UP_TEXT_Y);
    lv_obj_add_flag(s_up_text, LV_OBJ_FLAG_HIDDEN);
    s_up_bar = lv_bar_create(scr);
    lv_obj_set_size(s_up_bar, UP_BAR_W, 8);
    lv_obj_set_pos(s_up_bar, (BSP_LCD_H_RES - UP_BAR_W) / 2, UP_BAR_Y);
    lv_bar_set_range(s_up_bar, 0, 100);
    lv_obj_set_style_bg_color(s_up_bar, lv_color_hex(0x2A2F36), LV_PART_MAIN);
    lv_obj_set_style_bg_color(s_up_bar, lv_color_hex(0xB0B6BE), LV_PART_INDICATOR);
    lv_obj_add_flag(s_up_bar, LV_OBJ_FLAG_HIDDEN);

    s_dark_cover = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(s_dark_cover);
    lv_obj_set_size(s_dark_cover, BSP_LCD_H_RES, BSP_LCD_V_RES);
    lv_obj_set_style_bg_color(s_dark_cover, lv_color_hex(0x000000), 0);
    lv_obj_set_style_bg_opa(s_dark_cover, LV_OPA_COVER, 0);
    lv_obj_add_flag(s_dark_cover, LV_OBJ_FLAG_HIDDEN);

    /* Any touch wakes the backlight in the dark. */
    for (lv_indev_t *in = lv_indev_get_next(NULL); in; in = lv_indev_get_next(in)) {
        if (lv_indev_get_type(in) == LV_INDEV_TYPE_POINTER) lv_indev_add_event_cb(in, on_touch, LV_EVENT_PRESSED, NULL);
    }
    lv_timer_create(update, UPDATE_MS, NULL);
    update(NULL);
    lv_display_add_event_cb(lv_display_get_default(), on_refr_ready, LV_EVENT_REFR_READY, NULL);
    bsp_display_unlock();
    return ESP_OK;
}
