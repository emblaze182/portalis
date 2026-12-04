/*
 * Wall-clock time for the doorbell, from its servers: a relay's SETUP and a
 * director's answer say their time; there is no SNTP. The rules are in
 * time_rules.h: every time sets the clock, the floor (kept in flash) rises
 * only to a time two sources agreed on, and until the clock runs from an
 * agreed time certificates are checked against the floor, end only.
 *
 * The doorbell connects without waiting for time: the connect count rises
 * from the last one, and certificates are checked against the floor.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Loads the floor: the last agreed time saved, or the build time. */
esp_err_t net_time_start(void);

/* `source` (its certificate name) says its clock is `unix_ms`, on a
 * connection with this smoothed round-trip time. */
void net_time_offer(const char *source, int64_t unix_ms, uint32_t srtt_us);

/* True once a server has said its time since start. */
bool net_time_is_synced(void);

/* True while the clock runs from a time two sources agreed on. */
bool net_time_is_agreed(void);

/* Milliseconds since 1970-01-01 UTC: the clock once set, else the floor. */
int64_t net_time_now_ms(void);

/* The time to check a server's certificate against, and whether it is only
 * the floor (check its end only). */
int64_t net_time_check_ms(bool *floor_only);

#ifdef __cplusplus
}
#endif
