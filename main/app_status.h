/*
 * What the doorbell reports about itself, apart from its settings:
 * which firmware and setup, where it hangs, the ring button's state, and
 * the connection record: up time, why it started, since when it is
 * online, how often it dropped off and the last drop. Sent to the desk as
 * `status {...}`; RAM only, never saved.
 */
#pragma once

#include <stddef.h>

/* The status as JSON; returns its length, 0 if `cap` is too small. Any task. */
size_t app_status_json(char *out, size_t cap);

/* Why the chip started ("power on", "crash", "watchdog", ...); it keeps the
 * reason through the restart. Any task. */
const char *app_status_reset_reason(void);
