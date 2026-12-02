/*
 * Runs one QUIC connection over net_udp on the calling task: received
 * datagrams arrive through a queue from the lwIP thread, timers come from
 * qc_next_timeout(). All callbacks and the tick run on this task, so the
 * application may use the connection from them freely.
 */
#pragma once

#include "lwip/ip_addr.h"
#include "qc.h"

typedef struct {
    qc_config_t qc;
    ip_addr_t server;
    uint16_t port;
    /* Called on every loop pass; return false to close the connection. */
    bool (*tick)(qc_conn_t *c, void *ctx);
    void *tick_ctx;
    uint32_t tick_ms;            /* at least this often */
    /* Test only: UDP payloads larger than this are not sent, as if the
     * path dropped them (a smaller MTU on the way). 0 = off. */
    uint16_t test_drop_above;
} qc_driver_config_t;

/* Returns when the connection has closed. Fills `stats` if not NULL. */
int qc_driver_run(const qc_driver_config_t *cfg, qc_stats_t *stats);

/* --- several connections on one task (make before break) ----------
 *
 * qc_drv_open() starts a connection driven by the calling task; `cfg` must
 * stay valid until qc_drv_free(). The task calls qc_drv_step() for each of
 * its connections, then qc_drv_wait() until the earliest `next_us` they
 * gave: a datagram for any of them wakes it early. */
typedef struct qc_drv qc_drv_t;
qc_drv_t *qc_drv_open(const qc_driver_config_t *cfg);
/* One pass: received datagrams, timers, the tick, sending. Lowers `*next_us`
 * to when it wants the next pass. Returns false once the connection has
 * closed (its CONNECTION_CLOSE sent). */
bool qc_drv_step(qc_drv_t *d, uint64_t *next_us);
qc_conn_t *qc_drv_conn(qc_drv_t *d);
void qc_drv_wait(uint64_t until_us);
/* Frees it, closed or not; fills `stats` if not NULL. */
void qc_drv_free(qc_drv_t *d, qc_stats_t *stats);
