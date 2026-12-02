/*
 * Debug text panel at the bottom of the screen: status lines set by
 * the app and the last log lines, captured from ESP_LOG.
 *
 * Plain LVGL labels; an LVGL timer copies changed text into them a few
 * times per second, so callers never touch LVGL and never block.
 */
#pragma once

#include "esp_err.h"

#define DEBUG_OVERLAY_STATUS_LINES 14  /* lines set by the app */
#define DEBUG_OVERLAY_LOG_LINES    3   /* last log lines, captured from ESP_LOG */
#define DEBUG_OVERLAY_LINE_H       19
#define DEBUG_OVERLAY_H \
    ((DEBUG_OVERLAY_STATUS_LINES + DEBUG_OVERLAY_LOG_LINES) * DEBUG_OVERLAY_LINE_H + 8)

/* Call after the display is started. Also hooks ESP_LOG output. */
esp_err_t debug_overlay_init(void);

/* Set status line `line` (0 .. DEBUG_OVERLAY_STATUS_LINES-1). Any task. */
void debug_overlay_printf(int line, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
