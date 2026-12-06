/*
 * The QUIC client (components/quic/qc_conn.c, with the TLS client under
 * it) against a relay that sends anything. The harness builds the packets
 * around the fuzzer's frames, so they get past the header checks; the
 * crypto is opened up (fz_crypto.c).
 *
 * Records (kind % 8):
 *   0 an Initial packet with these frames      1 a Handshake packet
 *   2 a 1-RTT packet, key phase 0              3 a 1-RTT packet, key phase 1
 *   4 a datagram exactly as given              5 time passes (data: ms), timers run
 *   6 the application acts (data[0] picks: open a stream and write, write
 *     on the last stream, send a datagram, cancel a stream, close)
 *   7 several packets in one datagram: Initial and Handshake, halves of the data
 * After each record the harness takes everything the client sends.
 */
#include <string.h>
#include "esp_timer.h"
#include "fz_common.h"
#include "qc.h"
#include "qc_probe.h"

#define CID 8
static const uint8_t SERVER_CID[CID] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
static const uint8_t CLIENT_CID[CID] = { 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A };

static uint64_t s_pn[3];
static int s_connected, s_closed, s_streams, s_dgrams;
static size_t s_stream_bytes;
static int64_t s_last_stream = -1;

static void cb_connected(void *ctx) { (void)ctx; s_connected++; }
static void cb_closed(void *ctx, uint64_t e, bool by_peer, const char *why)
{
    (void)ctx; (void)e; (void)by_peer; (void)why;
    s_closed++;
}
static qc_conn_t *s_conn;
static void cb_stream(void *ctx, uint64_t id, const uint8_t *d, size_t n, bool fin)
{
    (void)ctx; (void)fin;
    if (n) { volatile uint8_t x = d[0] ^ d[n - 1]; (void)x; }   /* the bytes must be readable */
    s_streams++;
    s_stream_bytes += n;
    /* As MoQT does when it has no slot: cancel the stream from inside the
     * callback, and open another (this freed the stream under QUIC). */
    if (s_conn && n && (d[0] & 0x0f) == 0x0f) {
        qc_stream_cancel(s_conn, id, 0);
        if (d[n - 1] & 1) qc_open_uni(s_conn);
    }
}
static void cb_dgram(void *ctx, const uint8_t *d, size_t n)
{
    (void)ctx;
    if (n) { volatile uint8_t x = d[0] ^ d[n - 1]; (void)x; }
    uint64_t seq, delay;                       /* a NAT probe's pong is read from a datagram */
    if (qc_probe_decode(d, n, &seq, &delay)) { volatile uint64_t y = seq ^ delay; (void)y; }
    s_dgrams++;
}
static void cb_ticket(void *ctx, const tls13_ticket_t *t) { (void)ctx; (void)t; }

static size_t put_v2(uint8_t *p, size_t v) { p[0] = 0x40 | (uint8_t)(v >> 8); p[1] = (uint8_t)v; return 2; }

/* Wraps frames into a packet of space `sp` (0 Initial, 1 Handshake, 2 1-RTT). */
static size_t packet(uint8_t *out, size_t cap, int sp, int phase, const uint8_t *frames, size_t n)
{
    uint8_t body[1400];
    if (n > sizeof(body) - 32) n = sizeof(body) - 32;
    memcpy(body, frames, n);
    while (n < 20) body[n++] = 0x00;               /* PADDING: room for the header sample */
    size_t k = 0;
    uint16_t pn = (uint16_t)s_pn[sp]++;
    if (sp < 2) {
        out[k++] = 0xC0 | (sp == 0 ? 0x00 : 0x20) | 0x01;   /* long header, 2-byte packet number */
        out[k++] = 0; out[k++] = 0; out[k++] = 0; out[k++] = 1;
        out[k++] = CID; memcpy(out + k, CLIENT_CID, CID); k += CID;
        out[k++] = CID; memcpy(out + k, SERVER_CID, CID); k += CID;
        if (sp == 0) out[k++] = 0;                 /* no token */
        k += put_v2(out + k, 2 + n + 16);
    } else {
        out[k++] = 0x40 | (uint8_t)(phase << 2) | 0x01;
        memcpy(out + k, CLIENT_CID, CID); k += CID;
    }
    out[k++] = (uint8_t)(pn >> 8);
    out[k++] = (uint8_t)pn;
    if (k + n + 16 > cap) return 0;
    memcpy(out + k, body, n); k += n;
    memset(out + k, 0, 16); k += 16;               /* the tag: any will do */
    return k;
}

static void drain(qc_conn_t *c)
{
    uint8_t out[QC_MAX_PACKET];
    for (int i = 0; i < 64 && qc_send(c, out, sizeof(out), (uint64_t)fz_now_us); i++) {}
}

static void act(qc_conn_t *c, const uint8_t *d, size_t n)
{
    if (!n) return;
    switch (d[0] % 6) {
    case 0: s_last_stream = qc_open_bidi(c); break;
    case 1: s_last_stream = qc_open_uni(c); break;
    case 2:
        if (s_last_stream >= 0) qc_stream_write(c, (uint64_t)s_last_stream, d + 1, n - 1, n > 1 && (d[1] & 1));
        break;
    case 3: qc_datagram_send(c, d + 1, n - 1); break;
    case 4:
        if (s_last_stream >= 0) qc_stream_cancel(c, (uint64_t)s_last_stream, n > 1 ? d[1] : 0);
        s_last_stream = -1;
        break;
    default: qc_close(c, 0, "fuzz"); break;
    }
}

static const uint8_t KEY[32] = { 7 };

/* A peer that never answers again. However much is queued (stream
 * data, voice datagrams), qc_send must run dry by itself at every moment;
 * it must never keep a caller that sends until it returns 0 from reading
 * what came in. 1000 packets at one moment is far more than a window. */
static void silent_peer(qc_conn_t *c)
{
    uint8_t out[QC_MAX_PACKET];
    static uint8_t junk[8192];
    int64_t st = qc_is_connected(c) ? qc_open_uni(c) : -1;
    for (int round = 0; round < 60; round++) {   /* 24 s, under the idle timeout */
        if (st >= 0) qc_stream_write(c, (uint64_t)st, junk, sizeof(junk), false);
        if (s_last_stream >= 0) qc_stream_write(c, (uint64_t)s_last_stream, junk, sizeof(junk), false);
        /* Voice as the doorbell sends it: one datagram at a time, each in a
         * packet of its own, 20 ms apart. */
        for (int i = 0; i < 20; i++) {
            qc_datagram_send(c, junk, 120);
            int k = 0;
            while (qc_send(c, out, sizeof(out), (uint64_t)fz_now_us)) {
                if (++k > 1000) {
                    printf("FOUND: qc_send does not run dry with a silent peer (round %d)\n", round);
                    fflush(stdout);
                    abort();
                }
            }
            fz_now_us += 20000;
            /* A timer that is due must move on once handled: one that stays
             * due keeps the driver from waiting (a keep-alive that
             * could not go out while the table was full). */
            for (int j = 0;; j++) {
                uint64_t t = qc_next_timeout(c);
                if (t == UINT64_MAX || t > (uint64_t)fz_now_us) break;
                if (j == 3) {
                    printf("FOUND: a timer stays due with a silent peer (round %d)\n", round);
                    fflush(stdout);
                    abort();
                }
                qc_on_timeout(c, (uint64_t)fz_now_us);
                while (qc_send(c, out, sizeof(out), (uint64_t)fz_now_us)) {}
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint64_t seq, delay;                       /* the input as a pong, too */
    if (qc_probe_decode(data, size, &seq, &delay)) { volatile uint64_t y = seq ^ delay; (void)y; }
    size_t ca_len;
    const uint8_t *ca = fz_ca(&ca_len);
    static const uint8_t own_cert[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    qc_config_t cfg = {
        .server_name = FZ_SERVER_NAME, .server_cn = FZ_SERVER_NAME, .alpn = FZ_ALPN,
        .ca_der = ca, .ca_len = ca_len, .cert_der = own_cert, .cert_len = sizeof(own_cert), .key = KEY,
        .idle_timeout_ms = 30000, .keep_alive_ms = 5000, .wall_clock_ms = FZ_NOW_MS,
        .cb = { cb_connected, cb_closed, cb_stream, cb_dgram, cb_ticket, NULL },
    };
    memset(s_pn, 0, sizeof(s_pn));
    s_connected = s_closed = s_streams = s_dgrams = 0;
    s_stream_bytes = 0;
    s_last_stream = -1;
    fz_now_us = 1000000;
    qc_conn_t *c = qc_conn_new(&cfg, (uint64_t)fz_now_us);
    if (!c) return 0;
    s_conn = c;
    drain(c);
    fz_in_t in = { data, size, 0 };
    uint8_t kind;
    const uint8_t *d;
    size_t n;
    static uint8_t dg[2048];
    while (fz_next(&in, &kind, &d, &n)) {
        fz_now_us += 1000;
        size_t k = 0;
        switch (kind % 8) {
        case 0: case 1: case 2: case 3:
            k = packet(dg, sizeof(dg), kind % 8 < 2 ? kind % 8 : 2, kind % 8 == 3, d, n);
            break;
        case 4:
            k = n < sizeof(dg) ? n : sizeof(dg);
            memcpy(dg, d, k);
            break;
        case 5: {
            uint32_t ms = n ? d[0] : 1;
            if (n > 1) ms = ms << 8 | d[1];
            fz_now_us += (int64_t)ms * 1000;
            uint64_t t = qc_next_timeout(c);
            if (t != UINT64_MAX && t <= (uint64_t)fz_now_us) qc_on_timeout(c, (uint64_t)fz_now_us);
            break;
        }
        case 6: act(c, d, n); break;
        default: {
            size_t h = n / 2;
            k = packet(dg, sizeof(dg), 0, 0, d, h);
            if (k) k += packet(dg + k, sizeof(dg) - k, 1, 0, d + h, n - h);
            break;
        }
        }
        if (k) qc_recv(c, dg, k, (uint64_t)fz_now_us);
        drain(c);
    }
    if (fz_verbose()) {
        bool by_peer;
        const char *why = qc_close_reason(c, &by_peer);
        printf("quic: connected %d (now %d), closed %d (%s), stream data %d calls %zu bytes, datagrams %d",
               s_connected, qc_is_connected(c), s_closed, why ? why : "", s_streams, s_stream_bytes, s_dgrams);
    }
    silent_peer(c);
    if (fz_verbose()) {
        qc_stats_t qs;
        qc_get_stats(c, &qs);
        printf("; then a silent peer: %llu packets, %llu counted lost\n",
               (unsigned long long)qs.packets_sent, (unsigned long long)qs.packets_lost);
    }
    s_conn = NULL;
    qc_conn_free(c);
    return 0;
}
