/*
 * The doorbell's call screen: the bell button, the yellow "call
 * sent" symbol and the green "speak" symbol, and a status line, above the
 * debug panel. Plain LVGL widgets. The bell rings after it is held for
 * 3 s (an arc fills meanwhile); while the doorbell is not connected, the
 * bell and speak symbols blink in turn.
 */
#pragma once

#include <stdbool.h>
#include "esp_err.h"
#include "app_call.h"

/* Call after the display is started. */
esp_err_t app_ui_init(void);

/* Show this call state. Any task; applied by an LVGL timer. */
void app_ui_set_call(call_state_t state, bool online);

/* The relay is cut off from the core (REACH): shown as when not
 * connected, with its own text. Any task. */
void app_ui_set_cut_off(bool cut_off);

/* The periodic test calls fail: while no call runs, the bell and
 * speak symbols flash in opposition, 1 s, with their own text. Any task. */
void app_ui_set_test_failed(bool failed);

/* A firmware update in progress: `text` above a bar at `percent`;
 * NULL hides both. Any task; applied by an LVGL timer. */
void app_ui_set_update(const char *text, int percent);

/* Screen black and backlight off (true), or back (false): while the update
 * erases flash, which stops the display's refresh. Any task. */
void app_ui_set_dark(bool dark);

/* The black screen is drawn and the backlight is off; at once without a
 * display. */
bool app_ui_dark(void);

/* Before a soft restart: screen black, backlight off, waits up to 0.5 s.
 * Any task but the LVGL task. */
void app_ui_before_restart(void);
