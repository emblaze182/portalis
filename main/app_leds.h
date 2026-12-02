/*
 * The yellow ("call sent") and green ("speak") LEDs on header pins,
 * showing what the screen's two symbols show:
 *
 *   ring waiting for a desk     yellow blinks
 *   a desk has the ring         yellow on
 *   an operator talks           green on
 *   no network or relay         yellow and green blink in turn
 *   test calls failing   yellow and green flash in opposition, 1 s
 *
 * Each LED from its GPIO through a resistor to ground; -1 = none.
 */
#pragma once

#include <stdbool.h>
#include "esp_err.h"
#include "app_call.h"

esp_err_t app_leds_init(void);

/* Any task. */
void app_leds_set_call(call_state_t state, bool online);

/* The relay is cut off from the core: as not connected while
 * no call runs. Any task. */
void app_leds_set_cut_off(bool cut_off);

/* The periodic test calls fail: shown while no call runs. Any task. */
void app_leds_set_test_failed(bool failed);
