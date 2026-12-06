/*
 * The session's keep-alive. To a local relay, a mobile one among
 * them, 5 s and an idle time of 30 s: those packets stay on the network
 * here. To any other relay the interval learned for this network, else
 * 25 s, with an idle time of three intervals.
 *
 * Learning: while the session runs at one relay, a second connection from
 * its own UDP port goes to another relay's NAT probe and stays silent; it
 * asks for pongs after delays from 120 s up to 5 min, then ever finer
 * (qc_probe.h), and finds how long the NAT keeps a mapping without
 * traffic. The session then moves to a new connection at its relay,
 * while no call runs, with four fifths of that, at most 96 s.
 * Kept in flash per network. Forgotten, back to 25 s, when the relay had
 * to check a new address of ours three times in a row: the NAT let the
 * mapping go between two keep-alives. And checked after every passed
 * periodic test call: a NAT that gives the same port back, or a firewall
 * (IPv6), lets a mapping go without a new address; one pong after five
 * fourths of the keep-alive on the probe connection, two lost: forgotten,
 * back to 25 s at once and learning again.
 *
 * Only the MoQT task calls these.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "app_moqt.h"
#include "qc.h"

#define KA_LOCAL_MS        5000
#define KA_LOCAL_IDLE_MS   30000
#define KA_DEFAULT_MS      25000

/* Another relay to probe: an address of the session's family that is not
 * the session's own. */
typedef struct {
    const char *addr, *host;
    uint16_t port;
    bool v6;
} ka_place_t;

void app_ka_init(const app_moqt_identity_t *id);

/* The interval and idle time to open a session with. */
void app_ka_for(bool local, bool v6, uint32_t *keep_alive_ms, uint32_t *idle_timeout_ms);

/* The session is connected: a keep-alive above a third of the idle time
 * agreed (a relay that holds silent sessions only 30 s) comes down to it.
 * Returns the interval in force. */
uint32_t app_ka_connected(qc_conn_t *c, uint32_t keep_ms);

/* From the main session's tick while it is registered. `keep_ms` is the
 * interval it was opened with, `other` a relay to probe or NULL. Returns
 * true when the session should move to a new connection at its relay to
 * take another interval (only while no call runs). */
bool app_ka_tick(qc_conn_t *c, bool local, bool v6, uint32_t keep_ms, bool call_idle, const ka_place_t *other,
                 int64_t now);

/* Drives the probe's connection, if one runs: from the loop that drives
 * the sessions. */
void app_ka_step(uint64_t *next_us);

/* The probe stops, to start again later: the main session ended, or a
 * move runs (two connections at most). */
void app_ka_stop(const char *why);

/* A periodic test call passed: the learned interval is checked once,
 * from the next tick without a call. Any task. */
void app_ka_check_after_test(void);

/* For the status: the learned interval for this network and family
 * (0 = none), and whether a probe runs. */
void app_ka_status(bool v6, uint32_t *learned_ms, bool *probing);

/* Console or desk `nat forget`: what was learned is forgotten, on every
 * network; the session goes back to 25 s at once (a move, if it ran at
 * another interval), and learning starts again at once, or 30 s after
 * that move. Any task. */
void app_ka_forget(void);
