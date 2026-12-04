/*
 * A director's answer, and the list of directors (the answer's
 * "directors", a core relay's directors track, the firmware's list):
 *
 *   {"version":1,"valid_for":3600,
 *    "first":{"address":"203.0.113.10:17443","address6":"[2001:db8::a]:17443",
 *             "name":"c1.core-relay.relay-net","core":2},
 *    "second":{...},"third":{...},"failover":[{...},{...}],
 *    "enroll":{"address":"198.51.100.50:17443","name":"e1.enroll.relay-net"},
 *    "directors":[{"address":"203.0.113.2:17443","name":"d1.director.relay-net"}],
 *    "time":1764590400123}
 *
 * Every place is named `<name>.<role>.<network>`, by the certificate it
 * must show, and has an IPv4 address, an IPv6 one, or both, each with its
 * port. A place whose name is not of the role it stands for, or that has
 * no address that reads, is left out. No allocation outlives a call.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DIR_NAME_MAX      64
#define DIR_MAX_RELAYS    5      /* first, second, third and two failovers */
#define DIR_MAX_DIRECTORS 8
#define DIR_VALID_MAX_S   86400  /* an answer is held a day at most */

typedef struct {
    char name[DIR_NAME_MAX];     /* the certificate's name */
    char addr4[16];              /* "" when none */
    char addr6[46];              /* without brackets; "" when none */
    uint16_t port4, port6;
    int core;                    /* the core to start on, -1 for any */
} dir_place_t;

typedef struct {
    dir_place_t relays[DIR_MAX_RELAYS];   /* in the order to try */
    int n_relays;
    dir_place_t directors[DIR_MAX_DIRECTORS];
    int n_directors;
    dir_place_t enroll;
    bool has_enroll;
    uint32_t valid_for_s;        /* how long it is held, at most DIR_VALID_MAX_S */
    bool has_time;
    int64_t time_ms;             /* the director's clock, Unix ms */
} dir_answer_t;

/* Reads an answer for `network`. False when it is not an answer of
 * version 1 or names no relay. */
bool dir_parse_answer(const char *json, size_t len, const char *network, dir_answer_t *out);

/* Reads `{"directors":[...]}`: the number of directors read, up to `cap`,
 * or -1 when it is no such object. */
int dir_parse_directors(const char *json, size_t len, const char *network, dir_place_t *out, int cap);

/* Writes `{"directors":[...]}`, as dir_parse_directors reads it. Returns
 * its length, or 0 if it does not fit `cap` (with its terminating 0). */
size_t dir_format_directors(const dir_place_t *list, int n, char *out, size_t cap);

/* A GOAWAY's URI, in the form agreed with the relay network (MoQT's own:
 * the address to connect to in the authority, the port always given):
 *   ""   the same relay
 *   moqt://<address:port>?n=<name>[&c=<core>]
 *        another relay: its one address (`[v6]:port` or `a.b.c.d:port`,
 *        IPv6 only to a device that came over a global IPv6 address), the
 *        name its certificate must show (role core-relay or relay) and
 *        the core to start on.
 * Unknown parameters are skipped. DIR_GOAWAY_UNREAD: not of this form;
 * it counts as the same relay. */
typedef enum { DIR_GOAWAY_SAME, DIR_GOAWAY_RELAY, DIR_GOAWAY_UNREAD } dir_goaway_t;
dir_goaway_t dir_parse_goaway(const char *uri, const char *network, dir_place_t *out);

/* Writes a relay as dir_parse_goaway reads it: its IPv6 address if it has
 * one, else its IPv4 address; `c=` only with a core. Returns its length,
 * or 0 if it does not fit `cap`. */
size_t dir_format_goaway(const dir_place_t *p, char *out, size_t cap);
