#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;            /* device name, e.g. "xx/test/doorbell-<mac>" */
    /* Key and certificate come from app_identity at each connect (they
     * change at a renewal). */
    const uint8_t *ca;
    size_t ca_len;
    const char *relay_addr;      /* IPv4 address of the relay */
    const char *relay_addr6;     /* its IPv6 address, preferred when usable; "" = none */
    const char *relay_addr_2;    /* its second IPv4 address, for the NAT probe only; "" = none */
    const char *relay_addr6_2;   /* its second IPv6 address, for the NAT probe only; "" = none */
    uint16_t relay_port_2;       /* the port there; 0 = relay_port */
    uint16_t relay_port;
    const char *relay_host;      /* its name: "<name>.core-relay.<network>" */
} app_moqt_identity_t;

/* Holds the MoQT session with the relay; never returns. */
void app_moqt_run(const app_moqt_identity_t *id);

/* A note for the desks on the outgoing signal track, e.g. `fault button
 * stuck`: sent once the doorbell is registered. Any task; a few wait
 * at most, the oldest goes when full. */
void app_moqt_notify(const char *text);

/* Where the doorbell hangs now: "core", "local", "local, cut off", or ""
 * before its first session. Any task. */
const char *app_moqt_relay(void);

/* The connection record for the desk (in app_status), RAM only. Times are UTC
 * milliseconds; 0 = not known. Any task (written by the MoQT task only). */
typedef struct {
    bool online;
    int64_t online_at_ms;        /* online since (a move keeps it online) */
    uint32_t drops;              /* since the start; moves do not count */
    int64_t drop_at_ms;          /* the last drop */
    int64_t drop_off_ms;         /* how long it was offline then */
    int64_t off_total_ms;        /* offline since the start, in all (from boot to
                                    the first session too) */
    char drop_why[72];
    uint32_t keep_alive_ms;      /* the session's keep-alive in force; 0 = no session */
    uint32_t nat_ms;             /* the NAT's timeout learned on this network; 0 = none */
    bool nat_probe;              /* learning it now */
} app_moqt_status_t;
void app_moqt_status(app_moqt_status_t *out);

/* Test (console `move`): a move at the same relay as after a GOAWAY, make
 * before break, also during a call. Any task. */
void app_moqt_test_move(void);

/* The slots in use, a second old at most: MoQT tracks and QUIC streams. */
void app_moqt_slots(char *out, size_t cap);
