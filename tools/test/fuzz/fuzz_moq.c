/*
 * The MoQT client (components/moqt/moq_client.c) against a relay that
 * sends anything, over a stand-in for QUIC that takes every write.
 *
 * At the start the doorbell's client does what it does in a call: SETUP,
 * media subscriptions (voice whole, pictures in pieces), a media publish
 * and a firmware FETCH.
 *
 * Records (kind % 4):
 *   0 stream data: data[0] is the stream ID, data[1] bit 0 is FIN, the rest the bytes
 *   1 a datagram
 *   2 time passes (data[0] x 100 ms) and moq_tick runs
 *   3 the application acts (data[0] picks: send a signal, a media object,
 *     open/write/close a video group, unsubscribe, end the publish, start or
 *     cancel a fetch, subscribe to the relay's `.relay/directors`)
 */
#include <string.h>
#include "esp_timer.h"
#include "fz_common.h"
#include "moq.h"

/* --- QUIC stand-in ------------------------------------------------------ */

static int64_t s_next_bidi, s_next_uni;
static int s_writes, s_cancels;

int64_t qc_open_bidi(qc_conn_t *c) { (void)c; int64_t id = s_next_bidi; s_next_bidi += 4; return id; }
int64_t qc_open_uni(qc_conn_t *c) { (void)c; int64_t id = s_next_uni; s_next_uni += 4; return id; }
int64_t qc_open_uni_cap(qc_conn_t *c, uint32_t cap) { (void)cap; return qc_open_uni(c); }
size_t qc_stream_room(qc_conn_t *c, uint64_t id) { (void)c; (void)id; return 4096; }
/* Streams are open until cancelled (the last 64 kept), so the clean-up's
 * grace runs out and its drops are taken. */
static uint64_t s_gone[64];
static int s_gone_n;
void qc_stream_cancel(qc_conn_t *c, uint64_t id, uint64_t code)
{
    (void)c; (void)code;
    s_cancels++;
    s_gone[s_gone_n++ % 64] = id;
}
bool qc_stream_is_open(const qc_conn_t *c, uint64_t id)
{
    (void)c;
    for (int i = 0; i < 64 && i < s_gone_n; i++) {
        if (s_gone[i] == id) return false;
    }
    return true;
}
uint64_t qc_last_rx_us(const qc_conn_t *c) { (void)c; return (uint64_t)fz_now_us; }
int qc_datagram_send(qc_conn_t *c, const uint8_t *d, size_t n)
{
    (void)c;
    if (n) { volatile uint8_t x = d[0] ^ d[n - 1]; (void)x; }
    return 0;
}
size_t qc_stream_write(qc_conn_t *c, uint64_t id, const uint8_t *d, size_t n, bool fin)
{
    (void)c; (void)id; (void)fin;
    if (n) { volatile uint8_t x = d[0] ^ d[n - 1]; (void)x; }
    s_writes++;
    return n;
}

/* --- callbacks ---------------------------------------------------------- */

static int s_signals, s_media, s_parts, s_pieces, s_done;
static moq_client_t *s_m;

static void cb_state(void *ctx, moq_state_t st, const char *detail) { (void)ctx; (void)st; (void)detail; }
static void cb_signal(void *ctx, uint64_t g, const uint8_t *d, size_t n)
{
    (void)ctx; (void)g;
    if (n) { volatile uint8_t x = d[0] ^ d[n - 1]; (void)x; }
    s_signals++;
}
static void cb_pub(void *ctx, bool ok, uint64_t code, const char *why) { (void)ctx; (void)ok; (void)code; (void)why; }
static void cb_goaway(void *ctx, const char *uri, uint64_t ms) { (void)ctx; (void)uri; (void)ms; }
static void cb_reach(void *ctx, bool core, uint64_t ms) { (void)ctx; (void)core; (void)ms; }

static void on_media(void *ctx, uint64_t g, uint64_t ts, bool has_ts, const uint8_t *d, size_t n)
{
    (void)ctx; (void)g; (void)ts; (void)has_ts;
    if (n) { volatile uint8_t x = d[0] ^ d[n - 1]; (void)x; }
    s_media++;
}
static void on_part(void *ctx, uint64_t g, size_t total, size_t off, const uint8_t *d, size_t n)
{
    (void)ctx; (void)g;
    if (off + n > total) abort();                  /* a piece past the object's end */
    if (n) { volatile uint8_t x = d[0] ^ d[n - 1]; (void)x; }
    s_parts++;
}
static void on_piece(void *ctx, uint64_t g, uint64_t o, size_t total, size_t off, const uint8_t *d, size_t n)
{
    (void)ctx; (void)g; (void)o;
    if (off + n > total) abort();
    if (n) { volatile uint8_t x = d[0] ^ d[n - 1]; (void)x; }
    s_pieces++;
}
static void on_fetch_done(void *ctx, bool ok, uint64_t code, const char *why)
{
    (void)ctx; (void)ok; (void)code; (void)why;
    s_done++;
}

static int s_sub_audio, s_sub_video, s_sub_dir, s_pub;
static int64_t s_group = -1;

static void act(moq_client_t *m, const uint8_t *d, size_t n)
{
    if (!n) return;
    static const uint8_t obj[64] = { 0x78 };
    switch (d[0] % 10) {
    case 0: moq_send_signal(m, d + 1, n - 1); break;
    case 1: moq_media_send(m, s_pub, n, n * 960, d + 1, n - 1); break;
    case 2: s_group = moq_media_group_open(m, s_pub, n, 4096); break;
    case 3:
        if (s_group >= 0 && moq_media_group_fits(m, s_group, sizeof(obj))) {
            moq_media_group_write(m, s_group, 0, obj, sizeof(obj));
        }
        break;
    case 4:
        if (s_group >= 0) { moq_media_group_close(m, s_group); moq_linger(m, s_group); }
        s_group = -1;
        break;
    case 5: moq_media_unsubscribe(m, s_sub_audio); s_sub_audio = moq_media_subscribe(m, "audio-in", on_media, NULL); break;
    case 6: moq_media_done(m, s_pub); s_pub = moq_media_publish(m, "audio-out", 2); break;
    case 7: moq_fetch(m, "fw/p4-nano", "2.7.10", 0, 0, 1, 0, on_piece, on_fetch_done, NULL); break;
    case 8: moq_fetch_cancel(m); break;
    default:
        if (s_sub_dir >= 0) moq_media_unsubscribe(m, s_sub_dir);
        s_sub_dir = moq_relay_subscribe(m, "directors", on_part, NULL);
        if (s_sub_dir >= 0) (void)moq_relay_subscribed(m, s_sub_dir);
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    s_next_bidi = 0;
    s_next_uni = 2;
    s_writes = s_cancels = s_signals = s_media = s_parts = s_pieces = s_done = 0;
    s_gone_n = 0;
    s_group = -1;
    s_sub_dir = -1;
    fz_now_us = 1000000;
    moq_callbacks_t cb = { cb_state, cb_signal, cb_pub, cb_goaway, cb_reach, NULL };
    bool move = size && (data[0] & 0x80);
    moq_client_t *m = moq_client_new_move((qc_conn_t *)&s_next_bidi, "xx/test/doorbell-0123456789ab", 3, 3, move, &cb);
    if (!m) return 0;
    s_m = m;
    s_sub_audio = moq_media_subscribe(m, "audio-in", on_media, NULL);
    s_sub_video = moq_media_subscribe_parts(m, "video-in", on_part, NULL);
    moq_media_keep_newest(m, s_sub_video, 2);         /* as the doorbell keeps its pictures */
    s_pub = moq_media_publish(m, "audio-out", 2);
    moq_fetch(m, "fw/p4-nano", "2.7.10", 0, 0, 1, 0, on_piece, on_fetch_done, NULL);

    fz_in_t in = { data, size, 0 };
    uint8_t kind;
    const uint8_t *d;
    size_t n;
    while (fz_next(&in, &kind, &d, &n)) {
        fz_now_us += 1000;
        switch (kind % 4) {
        case 0:
            if (n >= 2) moq_on_stream_data(m, d[0], d + 2, n - 2, d[1] & 1);
            break;
        case 1: moq_on_datagram(m, d, n); break;
        case 2:
            fz_now_us += (int64_t)(n ? d[0] : 1) * 100000;
            moq_tick(m);
            break;
        default: act(m, d, n); break;
        }
    }
    if (fz_verbose()) {
        uint64_t relay_time = 0;
        bool has_time = moq_relay_time(m, &relay_time);
        printf("moq: state %d, signals %d, media %d, picture pieces %d, fetch pieces %d, fetch done %d, "
               "writes %d, cancels %d, relay time %s%llu\n", moq_state(m), s_signals, s_media, s_parts, s_pieces,
               s_done, s_writes, s_cancels, has_time ? "" : "none ", (unsigned long long)relay_time);
    }
    (void)s_sub_video;
    moq_client_free(m);
    s_m = NULL;
    return 0;
}
