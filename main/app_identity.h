/*
 * The doorbell's identity: its name, its working key and
 * certificate from the issuer (30 days), and the issuer's certificate built
 * into the firmware, which every server must chain to.
 *
 * daphnis's issuer service gives the certificates:
 *  - Renewal over MoQT through the relay, while the working certificate is
 *    valid, from two thirds of its lifetime: the doorbell publishes a PKCS#10
 *    request, signed with its current key, on `<name>/cert-request`
 *    and waits on `<name>/cert` for the
 *    answer (app_moqt.c drives it, this file makes the request and takes the
 *    answer).
 *  - The init method only when there is no valid working certificate: a
 *    direct QUIC connection to the issuer's door (udp 17002) with the birth
 *    certificate from the factory (the `birth` flash partition,
 *    tools/factory).
 * Every certificate is for a new key pair, made on the doorbell; the key
 * never leaves it. Server names end in the network's name,
 * CONFIG_APP_NETWORK.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

/* Loads the identity, enrolls with the birth certificate when there is no
 * valid working certificate (retrying until it succeeds) and starts the
 * renewal task. Needs the network and the clock. Blocks; call once. */
esp_err_t app_identity_init(void);

/* "xx/test/doorbell-<serial>", the serial being the Ethernet MAC. */
const char *app_identity_name(void);

/* The issuer's certificate, built into the firmware. */
const uint8_t *app_identity_ca(size_t *len);

/* Copies the current key (32 bytes) and certificate; returns the
 * certificate's length, 0 if `cap` is too small. Any task; the pair may
 * change at a renewal, so take a copy for each connection. */
size_t app_identity_get(uint8_t key[32], uint8_t *cert, size_t cap);

/* A server's name on the network: "<name>.<role>.<network>". */
void app_identity_server_name(char *out, size_t cap, const char *name, const char *role);

/* --- renewal over MoQT --------------------------------------- */

/* Room for the signed request: 15 bytes of header and lengths, the
 * certificate (up to 1024), the PKCS#10 request (up to 600), the signature
 * (up to 72). */
#define APP_IDENTITY_RENEWAL_MAX 1800

/* A renewal is due, its request is ready and the clock is set: writes the
 * signed request (the current
 * certificate, the PKCS#10 request for the new key, the time, all signed
 * with the current key) and returns its length, else 0. Signed anew at
 * every call, so the time in it is fresh when the same request goes again.
 * The new key waits here for the answer. Any task; takes about 10 ms. */
size_t app_identity_renewal_request(uint8_t *out, size_t cap);

/* The answer on `cert`: 0 and the certificate, or 1 and the reason. A
 * certificate that fits the waiting key is stored and used from the next
 * connection on. Returns true when installed. */
bool app_identity_renewal_answer(const uint8_t *data, size_t len);

/* The renewal got no answer (session lost, timeout): tried again later. */
void app_identity_renewal_failed(const char *why);

/* A relay refused our certificate (ended, unknown, or no certificate): the
 * doorbell enrolls again with its birth certificate, at most every 10 min. */
void app_identity_refused(const char *why);
