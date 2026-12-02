/*
 * The doorbell's settings: one JSON in NVS, kept over restarts and
 * firmware updates, set from the desk (signals `get settings`, `set {...}`)
 * and the serial console (`settings`, `settings set {...}`).
 *
 *   { "v": 1,
 *     "alias": "Main entrance",   shown at the desk instead of the name
 *     "speaker": 100,             0..100, live
 *     "mic": 33,                  microphone gain in dB, 0..42, live
 *     "brightness": 100,          % of what the ambient light gives, 25..200
 *     "ring_hold_ms": 3000,       hold the bell this long to ring, 0..10000
 *     "agc_gain_db": 12,          the AGC's maximum gain in dB, 0..30; applies
 *                                 after a restart (the front end takes it
 *                                 only when it is made)
 *     "button_mode": "auto",      ring button: "open" (normally open),
 *                                 "closed" (normally closed), or "auto":
 *                                 learned at the next start, then stored
 *     "button_stuck_s": 60,       pressed longer: fault "stuck", 10..600
 *     "button_flicker": 6,        more too-short changes in 2 s: fault
 *                                 "flicker", 3..50
 *     "test_interval_h": 24 }     periodic test call every this many hours,
 *                                 1..72; counted from the last test
 *
 * Write only: "console_password" (4..32 printable characters, no spaces)
 * sets the serial console's password for `settings set`. It is kept
 * apart, as a salted SHA-256 (NVS key `console_pw`), and never shown; until
 * it is set, CONFIG_APP_CONSOLE_PASSWORD holds.
 *
 * What the doorbell only reports is its status (app_status.h).
 * A missing field keeps its value (its default at first), an unknown one
 * is ignored, a value out of range is clamped. Every change applies at
 * once and is written to flash SAVE_DELAY after the last one.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

typedef struct {
    char alias[48];
    int speaker;
    int mic;
    int brightness;
    int ring_hold_ms;
    int agc_gain_db;
    char button_mode[8];        /* "auto", "open", "closed" */
    int button_stuck_s;
    int button_flicker;
    int test_interval_h;
} settings_t;

/* At start, before voice, backlight and bell: loads the saved settings. */
esp_err_t app_settings_init(void);

/* A copy of the current settings. Any task. */
void app_settings_get(settings_t *out);

/* Merges the fields of `json` and applies them; returns false with `err`
 * set if it is not a JSON object. Any task. */
bool app_settings_set_json(const char *json, size_t len, char *err, size_t err_cap);

/* Whether `pw` is the serial console's password. Any task. */
bool app_settings_password_ok(const char *pw);

/* All settings as JSON, as saved: only what can be set (what the
 * doorbell reports is in app_status). Returns its length, 0 if `cap` is too
 * small. */
size_t app_settings_json(char *out, size_t cap);

/* Called with the settings whenever they change. One listener. */
typedef void (*settings_changed_fn)(void);
void app_settings_on_change(settings_changed_fn fn);
