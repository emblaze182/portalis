/*
 * The status without a display: status lines and call states to the
 * log. Used by app_debug_overlay.c and app_ui.c when no display was found.
 */
#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include "app_call.h"
#include "esp_err.h"

esp_err_t headless_init(void);
void headless_vprintf(int line, const char *fmt, va_list ap);
void headless_set_call(call_state_t state, bool online);
