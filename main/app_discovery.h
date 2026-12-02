/*
 * Finding a local relay on the doorbell's own network:
 * a multicast question (128 bytes, "RSD1", kind 1, a nonce) to
 * 239.255.73.83 (TTL 1) and ff02::8073:7273, port 17373, when the network
 * comes up or its addresses change, and every DISCOVERY_EVERY; every local
 * relay answers by unicast with its QUIC port and name, and announces
 * itself once when it starts.
 *
 * The answer is only a hint: the address is where it came from, and the
 * doorbell connects to `<name>.relay.<network>`, whose certificate must
 * name it and come from our issuer, as every relay's (app_moqt.c).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t app_discovery_start(void);

typedef struct {
    char addr[48];               /* where the answer came from */
    bool v6;
    uint16_t port;               /* the relay's QUIC port */
    char host[96];               /* <name>.relay.<network> */
} found_relay_t;

/* The local relay heard last, if any and not resting. Any task. */
bool app_discovery_found(found_relay_t *out);

/* That relay could not be reached: not offered again for a while. */
void app_discovery_rest(void);
