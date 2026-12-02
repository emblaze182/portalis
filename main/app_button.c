/*
 * The ring button, normally open or normally closed, between
 * CONFIG_APP_RING_BUTTON_GPIO and ground (internal pull-up):
 *
 *  - Mode from the `button_mode` setting: "open" (rest high, a press pulls
 *    the pin low), "closed" (rest low, a press opens it), or "auto": the
 *    rest level is learned at start, during `ring_hold_ms` + 2 s of a steady
 *    pin, and stored as "open" or "closed". Learning again: set "auto" and
 *    restart.
 *  - A press is a departure from rest that holds STABLE_MS; the bell times
 *    the hold (app_bell).
 *  - Faults, which pause the button (the screen's bell keeps working):
 *    "stuck", pressed longer than `button_stuck_s`; "flicker", more than
 *    `button_flicker` glitches within 2 s. A glitch is an excursion that
 *    comes back to the same level within STABLE_MS, as from a loose
 *    contact or interference. The bounce of a real press or release ends
 *    in a new steady level and is not counted. Back to ok once the pin is
 *    steady at rest for RECOVER_MS.
 *  - Fast pressing is not a fault (a child, an impatient visitor): the
 *    button stays on and the desks get a note, at most once a minute.
 */
#include "app_button.h"

#include <stdio.h>
#include <string.h>
#include "app_bell.h"
#include "app_moqt.h"
#include "app_settings.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

static const char *TAG = "button";

#define POLL_MS        5
#define STABLE_MS      50            /* a level must hold this long to count */
#define FLICKER_WIN_MS 2000
#define RECOVER_MS     30000         /* steady at rest this long: ok again */
#define LEARN_EXTRA_MS 2000          /* learning: ring_hold_ms + this */
#define BUSY_WIN_MS    10000         /* fast pressing: presses counted in this */
#define BUSY_PRESSES   10            /* ... from this many on: a note */
#define BUSY_NOTE_MS   60000         /* at most one note this often */
#define GLITCH_MAX     64

static const char *volatile s_state = "none";

const char *app_button_state(void)
{
    return s_state;
}

#if CONFIG_APP_RING_BUTTON_GPIO >= 0

typedef enum { B_LEARNING, B_OK, B_STUCK, B_FLICKER } bstate_t;

static void set_state(bstate_t st, const char *note)
{
    static const char *names[] = { "learning", "ok", "fault: stuck", "fault: flicker" };
    s_state = names[st];
    if (note) {
        ESP_LOGW(TAG, "%s", note);
        app_moqt_notify(note);
    }
}

static int64_t ms(void)
{
    return esp_timer_get_time() / 1000;
}

static void button_task(void *arg)
{
    const gpio_num_t pin = (gpio_num_t)CONFIG_APP_RING_BUTTON_GPIO;
    settings_t set;
    app_settings_get(&set);

    int raw = gpio_get_level(pin), stable = raw;
    int64_t raw_since = ms();          /* raw level unchanged since */
    int64_t steady_since = ms();       /* no change and no glitch since */
    int pending = 0;                   /* raw changes since the last steady level */
    int64_t glitch_at[GLITCH_MAX];     /* times of glitches in the window */
    int glitches = 0;
    int64_t press_at[BUSY_PRESSES];    /* times of the last presses */
    int presses = 0;
    int64_t busy_noted = -BUSY_NOTE_MS, pressed_since = 0;
    bool pressed = false;

    int rest = -1;                     /* the rest level, -1 while learning */
    if (!strcmp(set.button_mode, "open")) rest = 1;
    else if (!strcmp(set.button_mode, "closed")) rest = 0;
    int64_t learn_ms = set.ring_hold_ms + LEARN_EXTRA_MS;
    bstate_t st = rest < 0 ? B_LEARNING : B_OK;
    set_state(st, NULL);
    if (rest < 0) ESP_LOGI(TAG, "learning the rest level: %lld ms of a steady pin", (long long)learn_ms);
    else ESP_LOGI(TAG, "normally %s", rest ? "open" : "closed");

    while (1) {
        int64_t now = ms();
        app_settings_get(&set);
        int level = gpio_get_level(pin);

        if (level != raw) {
            raw = level;
            raw_since = now;
            pending++;
        }
        if (now - raw_since >= STABLE_MS && pending) {
            if (raw != stable) {
                stable = raw;                    /* a real change; its bounce is not counted */
            } else {
                /* back at the same level: each excursion was a glitch */
                for (int k = 0; k < (pending + 1) / 2 && glitches < GLITCH_MAX; k++) glitch_at[glitches++] = now;
            }
            pending = 0;
            steady_since = now;
        }
        while (glitches && now - glitch_at[0] > FLICKER_WIN_MS) {
            memmove(glitch_at, glitch_at + 1, (size_t)(--glitches) * sizeof(glitch_at[0]));
        }
        bool steady_for = !pending && raw == stable;

        /* Flicker, whatever the state: the button pauses. */
        if (glitches > set.button_flicker && st != B_FLICKER) {
            if (pressed) app_bell_release(BELL_BUTTON);
            pressed = false;
            st = B_FLICKER;
            char note[64];
            snprintf(note, sizeof(note), "fault button flicker (%d glitches in 2 s)", glitches);
            set_state(st, note);
        }

        switch (st) {
        case B_LEARNING:
            if (steady_for && now - steady_since >= learn_ms) {
                rest = stable;
                st = B_OK;
                const char *mode = rest ? "open" : "closed";
                char json[40], err[32], note[48];
                snprintf(json, sizeof(json), "{\"button_mode\":\"%s\"}", mode);
                app_settings_set_json(json, strlen(json), err, sizeof(err));
                snprintf(note, sizeof(note), "button learned: normally %s", mode);
                set_state(st, note);
            }
            break;
        case B_OK: {
            bool now_pressed = stable != rest;
            if (now_pressed && !pressed) {
                pressed = true;
                pressed_since = now;
                app_bell_press(BELL_BUTTON);
                /* fast pressing: a note, never a fault */
                if (presses == BUSY_PRESSES) {
                    memmove(press_at, press_at + 1, (BUSY_PRESSES - 1) * sizeof(press_at[0]));
                    presses--;
                }
                press_at[presses++] = now;
                if (presses == BUSY_PRESSES && now - press_at[0] <= BUSY_WIN_MS && now - busy_noted >= BUSY_NOTE_MS) {
                    busy_noted = now;
                    char note[64];
                    snprintf(note, sizeof(note), "button pressed %d times in %lld s", BUSY_PRESSES,
                             (long long)((now - press_at[0]) / 1000 + 1));
                    ESP_LOGI(TAG, "%s", note);
                    app_moqt_notify(note);
                }
            } else if (!now_pressed && pressed) {
                pressed = false;
                app_bell_release(BELL_BUTTON);
            }
            if (pressed && now - pressed_since > (int64_t)set.button_stuck_s * 1000) {
                pressed = false;
                app_bell_release(BELL_BUTTON);
                st = B_STUCK;
                char note[48];
                snprintf(note, sizeof(note), "fault button stuck (pressed over %d s)", set.button_stuck_s);
                set_state(st, note);
            }
            break;
        }
        case B_STUCK:
        case B_FLICKER:
            /* back once steady (at rest, if the rest level is known) */
            if (steady_for && !glitches && now - steady_since >= RECOVER_MS && (rest < 0 || stable == rest)) {
                if (rest < 0) {
                    st = B_LEARNING;
                    set_state(st, "button ok: learning the rest level");
                    steady_since = now - learn_ms;              /* steady already: learn at once */
                } else {
                    st = B_OK;
                    set_state(st, "button ok");
                }
            }
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(POLL_MS));
    }
}

esp_err_t app_button_init(void)
{
    gpio_config_t c = {
        .pin_bit_mask = 1ULL << CONFIG_APP_RING_BUTTON_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    esp_err_t e = gpio_config(&c);
    if (e != ESP_OK) return e;
    s_state = "learning";
    ESP_LOGI(TAG, "ring button on GPIO%d, now %s", CONFIG_APP_RING_BUTTON_GPIO,
             gpio_get_level((gpio_num_t)CONFIG_APP_RING_BUTTON_GPIO) ? "high" : "low");
    return xTaskCreate(button_task, "button", 4096, NULL, 5, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}

#else

esp_err_t app_button_init(void)
{
    ESP_LOGI(TAG, "no ring button");
    return ESP_OK;
}

#endif
