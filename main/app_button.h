/*
 * The ring button: a button between CONFIG_APP_RING_BUTTON_GPIO and
 * ground. A press rings, as the bell on the screen does. Nothing without a
 * pin (-1).
 */
#pragma once

#include "esp_err.h"

esp_err_t app_button_init(void);

/* "ok", "learning", "fault: stuck", "fault: flicker", "none". */
const char *app_button_state(void);
