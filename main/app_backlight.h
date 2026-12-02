/*
 * Screen brightness from the ambient light. The camera measures the
 * light once a second (app_camera.c); the backlight follows the median of
 * the last 10 readings, in the display's 255 steps,
 * between 3% in the dark and 100% in bright light, and fades between
 * steps. In the dark, a touch brings it to full brightness for 30 s.
 */
#pragma once

#include <stdbool.h>
#include "esp_err.h"

esp_err_t app_backlight_init(void);

/* One light reading: picture brightness per unit of exposure, see
 * app_camera.c. 0 means the camera sees nothing at its maximum. Any task. */
void app_backlight_ambient(float light);

/* The last 10 s of readings: lowest, median (what the backlight follows)
 * and highest, for the log. The camera's task. */
void app_backlight_light_stats(float *low, float *median, float *high);

/* The screen was touched. Any task. */
void app_backlight_touch(void);

/* The brightness setting: % of what the light gives, 25..200; the
 * next light reading applies it. Any task. */
void app_backlight_set_scale(int percent);

/* The first screen is drawn: the backlight comes on (until then it is off).
 * From the LVGL task. */
void app_backlight_ready(void);

/* Off at once (true), back to its level at once (false): while flash is
 * erased. Any task. */
void app_backlight_dark(bool dark);

/* The backlight is off now after app_backlight_dark(true). */
int app_backlight_dark_now(void);

/* Current backlight in percent, and in the display's steps 0..255, for
 * the log. */
int app_backlight_percent(void);
int app_backlight_level(void);
