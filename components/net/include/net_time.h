/*
 * Wall-clock time for the doorbell.
 *
 * Certificates need valid time, and the MoQT connect count is the device
 * clock in milliseconds. Nothing may connect to a relay
 * before net_time_is_synced() is true.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "freertos/FreeRTOS.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Start time synchronisation (SNTP). Call after net_if_start(). */
esp_err_t net_time_start(void);

/* True once the clock has been set from the network at least once. */
bool net_time_is_synced(void);

/* Wait for the first synchronisation. */
esp_err_t net_time_wait_synced(TickType_t timeout);

/* Milliseconds since 1970-01-01 UTC. Meaningless before the first sync. */
int64_t net_time_now_ms(void);

#ifdef __cplusplus
}
#endif
