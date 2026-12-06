/*
 * QUIC version 1 client for the doorbell (RFC 9000, 9001, 9002, 9221), in a
 * narrow scope: one connection, client only, streams and unreliable
 * datagrams, tickets, no 0-RTT, no connection migration of our own.
 *
 * Sans-I/O: the caller passes received UDP payloads in, asks for UDP
 * payloads to send, and calls qc_on_timeout() at qc_next_timeout().
 * Not thread-safe: one task drives a connection (see qc_driver.h).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "tls13.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Largest UDP payload: fills a 1500-byte Ethernet frame (IPv6 header
 * included); no path MTU discovery yet. A connection sets its own
 * limit (`max_packet`), for what it sends and what it accepts from the
 * peer. Initial packets are padded only to the minimum. */
#define QC_MAX_PACKET 1452
#define QC_INITIAL_SIZE 1200

typedef struct qc_conn qc_conn_t;

typedef struct {
    void (*connected)(void *ctx);                      /* handshake confirmed */
    void (*closed)(void *ctx, uint64_t error, bool by_peer, const char *reason);
    /* In-order stream data. `fin` marks the end of the peer's side. */
    void (*stream_data)(void *ctx, uint64_t id, const uint8_t *data, size_t len, bool fin);
    void (*datagram)(void *ctx, const uint8_t *data, size_t len);
    void (*ticket)(void *ctx, const tls13_ticket_t *ticket);
    void *ctx;
} qc_callbacks_t;

typedef struct {
    const char *server_name;
    const char *server_cn;            /* expected role and name */
    const char *server_old_name;      /* also accepted as name and CN */
    const char *server_cn_suffix;     /* instead: any CN ending in it (tls13.h) */
    const char *alpn;
    const uint8_t *ca_der;
    size_t ca_len;
    const uint8_t *cert_der;
    size_t cert_len;
    const uint8_t *key;               /* 32-byte P-256 private key */
    const tls13_ticket_t *resume;     /* or NULL */
    uint32_t idle_timeout_ms;         /* ours; the smaller of both applies */
    uint32_t keep_alive_ms;           /* PING after this long without sending; 0 = off */
    int64_t wall_clock_ms;            /* for certificate validity and ticket age */
    bool wall_clock_is_floor;         /* only a time the clock is past: certificate ends only */
    bool to_core;                     /* start on core `core` of a server of several cores: */
    uint8_t core;                     /*   the first byte of our first connection ID names it */
    uint16_t max_packet;              /* UDP payload limit both ways, QC_INITIAL_SIZE..QC_MAX_PACKET; 0 = QC_MAX_PACKET */
    qc_callbacks_t cb;
} qc_config_t;

typedef struct {
    uint64_t packets_sent, packets_received, packets_lost, packets_dropped;
    uint64_t datagrams_sent, datagrams_received;
    uint32_t srtt_us, rttvar_us, min_rtt_us;
    uint32_t pto_count;
    /* PATH_CHALLENGEs received: the peer checks a new address of ours,
     * as after a NAT gave us a new mapping. */
    uint32_t path_challenges;
} qc_stats_t;

/* `now_us` is a monotonic clock in microseconds. */
qc_conn_t *qc_conn_new(const qc_config_t *cfg, uint64_t now_us);
void qc_conn_free(qc_conn_t *c);

void qc_recv(qc_conn_t *c, const uint8_t *data, size_t len, uint64_t now_us);
/* Next UDP payload to send, or 0 when there is nothing. Call until 0. */
size_t qc_send(qc_conn_t *c, uint8_t *out, size_t cap, uint64_t now_us);
uint64_t qc_next_timeout(const qc_conn_t *c);    /* UINT64_MAX if none */
void qc_on_timeout(qc_conn_t *c, uint64_t now_us);

bool qc_is_connected(const qc_conn_t *c);
/* Once closed: the reason given (by us or the peer), else NULL. */
const char *qc_close_reason(const qc_conn_t *c, bool *by_peer);
/* Once closed: its error code, and whether the peer closed with an
 * application (MoQT) error rather than a transport one; 0 before. */
uint64_t qc_close_error(const qc_conn_t *c, bool *app);
bool qc_is_closed(const qc_conn_t *c);
bool qc_is_resumed(const qc_conn_t *c);
/* The name (CN) of the server's certificate, once checked; else NULL. */
const char *qc_peer_name(const qc_conn_t *c);
void qc_close(qc_conn_t *c, uint64_t error, const char *reason);
void qc_get_stats(const qc_conn_t *c, qc_stats_t *st);
/* The idle timeout in force: ours, or the peer's once its transport
 * parameters came, whichever is smaller. */
uint32_t qc_idle_timeout_ms(const qc_conn_t *c);
/* A new keep-alive interval (0 = off), from the next packet on. */
void qc_set_keep_alive(qc_conn_t *c, uint32_t ms);

/* Streams. Returns the new stream id, or -1 when the peer's limit is reached. */
int64_t qc_open_bidi(qc_conn_t *c);
int64_t qc_open_uni(qc_conn_t *c);
/* Queue bytes on a stream; returns how many were taken (buffer space). */
size_t qc_stream_write(qc_conn_t *c, uint64_t id, const uint8_t *data, size_t len, bool fin);
/* A unidirectional stream with a send buffer of `cap` bytes (for media). */
int64_t qc_open_uni_cap(qc_conn_t *c, uint32_t cap);
/* Send this stream after all others; among such streams the oldest goes
 * first (video groups behind signals and requests). */
void qc_stream_set_low(qc_conn_t *c, uint64_t id);
/* Bytes written on our streams and never sent yet; only the low ones if
 * `low_only`. */
size_t qc_send_backlog(const qc_conn_t *c, bool low_only);
/* Is the stream still held (not both directions finished)? */
bool qc_stream_is_open(const qc_conn_t *c, uint64_t id);
/* Streams held now: ours, and the relay's. */
void qc_stream_counts(const qc_conn_t *c, int *own, int *peer);
/* When the last packet came from the peer (the clock given to qc_recv). */
uint64_t qc_last_rx_us(const qc_conn_t *c);
/* Bytes that qc_stream_write would take now. */
size_t qc_stream_room(qc_conn_t *c, uint64_t id);
/* Cancel both directions of a stream: STOP_SENDING and RESET_STREAM with
 * `code`; the stream is freed at once. */
void qc_stream_cancel(qc_conn_t *c, uint64_t id, uint64_t code);


/* Queue an unreliable datagram. Returns 0, or -1 if too large or not allowed. */
int qc_datagram_send(qc_conn_t *c, const uint8_t *data, size_t len);
size_t qc_datagram_max(const qc_conn_t *c);

#ifdef __cplusplus
}
#endif
