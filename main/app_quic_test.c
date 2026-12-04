/*
 * Stage 3 test: the doorbell's own QUIC client.
 *
 * 1. Against the quinn echo peer (tools/devtest, UDP 17444): handshake with
 *    client certificate, a small and a 10 KB stream echoed, the server's own
 *    stream received, 50 datagrams echoed with round-trip times, a ticket.
 * 2. The same peer again, resumed with that ticket.
 * 3. The daphnis relay (tools/comrelay, UDP 17443): handshake with the relay's
 *    certificate checks, then the connection held with keep-alives.
 */
#include <string.h>
#include "app_debug_overlay.h"
#include "app_quic_test.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "net_time.h"
#include "qc_driver.h"
#include "sdkconfig.h"

static const char *TAG = "quic_test";

#define STATUS_LINE 11
#define BIG_LEN     10240
#define DGRAMS      50

typedef struct {
    bool relay;                 /* run 3: only hold the connection */
    int64_t start_us, connected_us, last_dg_us;
    int64_t hold_ms;
    int64_t small_id, big_id;
    char small_rx[64];
    size_t small_len;
    bool small_ok;
    size_t big_len;
    bool big_ok, big_bad;
    char uni_rx[64];
    size_t uni_len;
    bool uni_ok;
    int dg_sent, dg_recv;
    int64_t dg_rtt_sum, dg_rtt_max;
    tls13_ticket_t ticket;
    bool have_ticket;
    bool closed_by_peer;
    uint64_t close_error;
    char close_reason[64];
} qt_t;

static uint8_t big_byte(size_t i) { return (uint8_t)(i * 7 + (i >> 8)); }

static void on_stream(void *ctx, uint64_t id, const uint8_t *d, size_t n, bool fin)
{
    qt_t *t = ctx;
    if ((int64_t)id == t->small_id) {
        size_t room = sizeof(t->small_rx) - 1 - t->small_len;
        memcpy(t->small_rx + t->small_len, d, n < room ? n : room);
        t->small_len += n < room ? n : room;
        if (fin) t->small_ok = strcmp(t->small_rx, "hello stream") == 0;
    } else if ((int64_t)id == t->big_id) {
        for (size_t i = 0; i < n; i++) {
            if (d[i] != big_byte(t->big_len + i)) t->big_bad = true;
        }
        t->big_len += n;
        if (fin) t->big_ok = !t->big_bad && t->big_len == BIG_LEN;
    } else if ((id & 3) == 3) {                                    /* server's uni stream */
        size_t room = sizeof(t->uni_rx) - 1 - t->uni_len;
        memcpy(t->uni_rx + t->uni_len, d, n < room ? n : room);
        t->uni_len += n < room ? n : room;
        if (fin) t->uni_ok = strcmp(t->uni_rx, "hello from quinn") == 0;
    }
}

static void on_datagram(void *ctx, const uint8_t *d, size_t n)
{
    qt_t *t = ctx;
    int64_t sent;
    if (n == 12 && memcmp(d, "DGRM", 4) == 0) {
        memcpy(&sent, d + 4, 8);
        int64_t rtt = esp_timer_get_time() - sent;
        t->dg_recv++;
        t->dg_rtt_sum += rtt;
        if (rtt > t->dg_rtt_max) t->dg_rtt_max = rtt;
    }
}

static void on_ticket(void *ctx, const tls13_ticket_t *tk)
{
    qt_t *t = ctx;
    t->ticket = *tk;
    t->have_ticket = true;
}

static void on_closed(void *ctx, uint64_t err, bool by_peer, const char *reason)
{
    qt_t *t = ctx;
    t->closed_by_peer = by_peer;
    t->close_error = err;
    snprintf(t->close_reason, sizeof(t->close_reason), "%s", reason);
}

static bool tick(qc_conn_t *c, void *ctx)
{
    qt_t *t = ctx;
    int64_t now = esp_timer_get_time();
    if (!qc_is_connected(c)) {
        return now - t->start_us < 10 * 1000000LL;               /* give up after 10 s */
    }
    if (!t->connected_us) {
        t->connected_us = now;
        if (!t->relay) {
            t->small_id = qc_open_bidi(c);
            qc_stream_write(c, t->small_id, (const uint8_t *)"hello stream", 12, true);
            static uint8_t big[BIG_LEN];
            for (size_t i = 0; i < BIG_LEN; i++) big[i] = big_byte(i);
            t->big_id = qc_open_bidi(c);
            size_t took = qc_stream_write(c, t->big_id, big, BIG_LEN, true);
            if (took != BIG_LEN) ESP_LOGW(TAG, "big stream took only %u", (unsigned)took);
        }
    }
    if (t->relay) {
        return now - t->connected_us < t->hold_ms * 1000;
    }
    if (t->dg_sent < DGRAMS && now - t->last_dg_us >= 20000) {
        uint8_t d[12];
        memcpy(d, "DGRM", 4);
        memcpy(d + 4, &now, 8);
        if (qc_datagram_send(c, d, sizeof(d)) == 0) {
            t->dg_sent++;
            t->last_dg_us = now;
        }
    }
    bool done = t->small_ok && t->big_ok && t->uni_ok && t->dg_sent == DGRAMS &&
                now - t->last_dg_us > 500000 && (t->have_ticket || t->hold_ms < 0);
    return !done && now - t->start_us < 15 * 1000000LL;
}

static int run(const char *what, uint16_t port, const char *host, const char *cn,
               const app_quic_identity_t *id, qt_t *t, const tls13_ticket_t *resume,
               qc_stats_t *st, bool *resumed)
{
    bool cfg_floor;
    int64_t cfg_now = net_time_check_ms(&cfg_floor);
    qc_driver_config_t cfg = {
        .qc = {
            .server_name = host,
            .server_cn = cn,
            .alpn = "moqt-18",
            .ca_der = id->ca, .ca_len = id->ca_len,
            .cert_der = id->cert, .cert_len = id->cert_len,
            .key = id->key,
            .resume = resume,
            .idle_timeout_ms = 30000,
            .keep_alive_ms = 5000,
            .wall_clock_ms = cfg_now,
            .wall_clock_is_floor = cfg_floor,
            .cb = { .stream_data = on_stream, .datagram = on_datagram, .ticket = on_ticket,
                    .closed = on_closed, .ctx = t },
        },
        .port = port,
        .tick = tick,
        .tick_ctx = t,
        .tick_ms = 20,
    };
    ipaddr_aton(CONFIG_APP_NET_TEST_SERVER_V4, &cfg.server);
    t->start_us = esp_timer_get_time();
    t->small_id = t->big_id = -1;
    ESP_LOGI(TAG, "%s: connecting to %s port %u", what, CONFIG_APP_NET_TEST_SERVER_V4, port);
    int ret = qc_driver_run(&cfg, st);
    *resumed = resume != NULL && t->connected_us != 0;
    return ret;
}

static void report(const char *what, const qt_t *t, const qc_stats_t *st)
{
    ESP_LOGI(TAG, "%s: handshake %lld ms; packets sent %llu received %llu lost %llu dropped %llu; "
             "srtt %.2f ms",
             what, t->connected_us ? (long long)((t->connected_us - t->start_us) / 1000) : -1LL,
             (unsigned long long)st->packets_sent, (unsigned long long)st->packets_received,
             (unsigned long long)st->packets_lost, (unsigned long long)st->packets_dropped,
             st->srtt_us / 1000.0);
    if (t->close_reason[0] || t->close_error) {
        ESP_LOGI(TAG, "%s: closed by %s, error 0x%llx \"%s\"", what, t->closed_by_peer ? "peer" : "us",
                 (unsigned long long)t->close_error, t->close_reason);
    }
}

void app_quic_test_run(const app_quic_identity_t *id)
{
    static qt_t t1, t2, t3;
    qc_stats_t s1 = { 0 }, s2 = { 0 }, s3 = { 0 };
    bool r;

    memset(&t1, 0, sizeof(t1));
    run("echo", 17444, "relay.test", "test.relay." CONFIG_APP_NETWORK, id, &t1, NULL, &s1, &r);
    report("echo", &t1, &s1);
    ESP_LOGI(TAG, "echo: small stream %s, 10 KB stream %s (%u bytes), server stream %s, "
             "datagrams %d/%d back, rtt avg %.2f max %.2f ms, ticket %s",
             t1.small_ok ? "ok" : "FAIL", t1.big_ok ? "ok" : "FAIL", (unsigned)t1.big_len,
             t1.uni_ok ? "ok" : "FAIL", t1.dg_recv, t1.dg_sent,
             t1.dg_recv ? t1.dg_rtt_sum / 1000.0 / t1.dg_recv : 0.0, t1.dg_rtt_max / 1000.0,
             t1.have_ticket ? "yes" : "no");

    memset(&t2, 0, sizeof(t2));
    t2.hold_ms = -1;                                       /* no ticket needed this time */
    bool resumed_ok = false;
    if (t1.have_ticket) {
        run("resumed", 17444, "relay.test", "test.relay." CONFIG_APP_NETWORK, id, &t2, &t1.ticket, &s2, &r);
        report("resumed", &t2, &s2);
        resumed_ok = t2.small_ok && t2.big_ok;
        ESP_LOGI(TAG, "resumed: streams %s", resumed_ok ? "ok" : "FAIL");
    }

    /* The daphnis relay is now reached through the MoQT session (app_moqt.c). */
    (void)t3;
    (void)s3;

    bool echo_ok = t1.small_ok && t1.big_ok && t1.uni_ok && t1.dg_recv >= DGRAMS - 2;
    debug_overlay_printf(STATUS_LINE, "QUIC echo %s %lldms dg %d/%d | resumed %s",
                         echo_ok ? "ok" : "FAIL",
                         t1.connected_us ? (long long)((t1.connected_us - t1.start_us) / 1000) : -1LL,
                         t1.dg_recv, t1.dg_sent, resumed_ok ? "ok" : "FAIL");
}
