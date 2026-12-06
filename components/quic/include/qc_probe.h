/*
 * The NAT probe ("nat-probe/1", agreed with the relays): on a second,
 * silent connection the doorbell asks a relay for a pong after a delay. A
 * pong that comes shows that the NAT kept the connection's mapping that
 * long without traffic. Ping and pong are QUIC DATAGRAMs of two QUIC
 * variable-length integers, a sequence number and the delay in
 * milliseconds, nothing after; the pong carries the ping's two numbers.
 *
 * And the search for the longest delay a pong still comes after, up to a
 * top: from a first delay, while pongs come, twice the delay, at most the
 * top; a pong at the top ends it. Once a pong is lost, each try goes
 * halfway between the longest delay kept and the shortest lost, until
 * half that gap is under the resolution. A pong lost at a delay is tried
 * once more there before it counts: one lost packet is no NAT.
 *
 * No ESP-IDF here: the host tests build it as it is.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define QC_PROBE_ALPN "nat-probe/1"
#define QC_PROBE_MAX  16                 /* two integers of at most 8 bytes */

/* Writes a ping (or pong); returns its length. */
size_t qc_probe_encode(uint8_t out[QC_PROBE_MAX], uint64_t seq, uint64_t delay_ms);

/* Reads one: exactly two integers and nothing after. */
bool qc_probe_decode(const uint8_t *d, size_t n, uint64_t *seq, uint64_t *delay_ms);

typedef struct {
    uint32_t delay_ms;       /* the delay to try next; 0 once done */
    uint32_t good_ms;        /* the longest delay a pong came after; 0 if none did */
    uint32_t lost_ms;        /* the shortest delay its pong was lost at; 0 while none was */
    uint32_t top_ms;
    uint32_t resolution_ms;
    bool again;              /* the pong at this delay was lost once */
    uint16_t tries;
} qc_ka_search_t;

/* `kept_ms`: a delay known to keep already (0 = none); the search then
 * starts at twice it, and is done at once if it is the top or above. */
void qc_ka_search_start(qc_ka_search_t *s, uint32_t first_ms, uint32_t kept_ms, uint32_t top_ms,
                        uint32_t resolution_ms);

/* The result of a try at s->delay_ms: did its pong come in time? */
void qc_ka_search_result(qc_ka_search_t *s, bool pong);

static inline bool qc_ka_search_done(const qc_ka_search_t *s)
{
    return s->delay_ms == 0;
}
