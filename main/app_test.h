/*
 * The periodic test call: every `test_interval_h`
 * (settings, 24 h by default, at most 72 h) and on request (desk signal
 * `test`, console `test`), the doorbell calls the test service behind the
 * relay over the same path as a real call, with audio only:
 *
 *   doorbell -> service  test <call> <interval_h> <up_s> <reset>
 *                                                   repeated every 5 s, 20 s at most
 *   service -> doorbell  answer <call>              it holds our incoming track
 *   both ways            audio, 10 s (`audio-out.<tag>`, `audio-in`); the
 *                        doorbell does not play what it hears
 *   doorbell -> service  test report <call> {"rx":..,"lost":..,"jitter_ms":..,"rtt_ms":..}
 *   service -> doorbell  test result <call> ok <quality>
 *                        test result <call> failed <quality or -> <why>
 *
 * Quality is 1..5, the service's estimate from loss, jitter and delay both
 * ways (ITU-T G.107 E-model). A ring or a call cancels a test at once; it
 * runs again 5 minutes later. A failed test is tried again after 5, 10 and
 * 15 minutes; after the third failure in a row the doorbell is "failing":
 * both symbols and LEDs flash in opposition, 1 s, and the desks get
 * `test failed <why>`, until a test passes (`test ok`). Everything is kept
 * in RAM only; the first test runs 1 minute after the first registration.
 * The service counts tests sent less than 3 minutes after a start: three
 * within an hour are a boot loop, which it tells the desks.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "app_call.h"

/* A test as soon as the doorbell is idle and registered. Any task. */
void app_test_request(void);

/* From the MoQT task, every tick. `rtt_ms` is the session's smoothed round
 * trip to the relay. Returns true when the status changed. */
bool app_test_tick(int64_t now_us, bool registered, uint32_t rtt_ms, call_send_fn send, void *ctx);

/* A signal on the incoming track; true if it belonged to the test call.
 * From the MoQT task. */
bool app_test_on_signal(const uint8_t *data, size_t len, int64_t now_us);

/* The test call has its audio open (voice on, nothing played). */
bool app_test_audio_on(void);

/* One audio packet heard during the test (`group` is its sequence). */
void app_test_audio(uint64_t group, uint64_t ts48, bool has_ts, int64_t now_us);

/* The incoming track or the session was lost. From the MoQT task. */
void app_test_on_lost(void);

typedef struct {
    int64_t next_in_s;          /* until the next test, 0 = due or running */
    bool running;
    bool failing;               /* three failures in a row, not passed since */
    bool done;                  /* a test has run since the start */
    int64_t last_at_ms;         /* UTC */
    bool last_ok;
    float last_quality;         /* 1..5, 0 = none */
    char last_why[64];
} app_test_status_t;

/* Any task (written by the MoQT task). */
void app_test_status(app_test_status_t *out);

/* A test call runs (calling, talking or waiting for its result). Any task. */
bool app_test_running(void);
