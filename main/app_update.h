/*
 * Firmware updates over the relay. Two slots (ota_0, ota_1); images
 * are signed with the release key and checked before the switch; a new
 * image must confirm itself by registering at the relay within
 * CONFIRM_LIMIT, or it restarts into the previous one.
 *
 *  - Hello: on every new session and every 3 days the doorbell sends the
 *    signal `hello fw <version> <image hash, 8 hex> board <setup>` on its
 *    outgoing signal track, and when the service asks with `hello?` on
 *    the system track. Desks ignore it; the firmware service reads it.
 *  - Offer: the service sends `update <version> <size> <sha256, 64 hex>
 *    <objects>` on the track `<doorbell>/system`, which the doorbell keeps a
 *    waiting SUBSCRIBE for.
 *  - Download: a standalone FETCH of `fw/<setup>` / `<version>`, one piece
 *    per group (object 0), as daphnis measured it, into PSRAM; after a
 *    break it fetches from the next missing group.
 *    Only while no call runs; a call stops it and it goes on afterwards.
 *  - Install: the sha256 must match; esp_ota checks the signature; then the
 *    doorbell restarts into it as soon as no call runs.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "moq.h"

/* At start: a new image that is not confirmed in time is rolled back. */
esp_err_t app_update_init(void);

/* The doorbell is registered at the relay: a new image is good. Any task;
 * does something only once per boot. */
void app_update_confirm(void);

/* Sends one signal text on the outgoing track; 0 if queued. */
typedef int (*update_send_fn)(const char *text, size_t len, void *ctx);

/* From the MoQT task, every tick. `session` changes with every new MoQT
 * session; `m` is that session's client. */
void app_update_tick(moq_client_t *m, uint64_t session, bool registered, bool call_idle,
                     int64_t now_us, update_send_fn send, void *ctx);

/* The running firmware's version and the first 8 hex digits of its image
 * hash. */
const char *app_update_version(void);
const char *app_update_hash8(void);

/* A new session takes over in a hop (make before break): it says no hello,
 * the firmware service knows the doorbell. From the MoQT task. */
void app_update_hop(void);
