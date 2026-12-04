/*
 * The incoming signal track of the MoQT client (components/moqt/moq_client.c)
 * on a slow line: a desk's signal that comes before the relay's SUBSCRIBE_OK,
 * and one that comes after the PUBLISH_DONE ending the desk's track.
 * The relay is played here, over a stand-in for QUIC that takes every write.
 */
#include <stdarg.h>
#include <string.h>
#include "esp_timer.h"
#include "moq.h"

int64_t fz_now_us = 1000000;

static int s_fail, s_checks;
#define CHECK(c, ...) do { s_checks++; if (!(c)) { s_fail++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

/* --- QUIC stand-in ------------------------------------------------------ */

static int64_t s_next_bidi, s_next_uni = 2;
static uint64_t s_gone[64];
static int s_gone_n;
int64_t qc_open_bidi(qc_conn_t *c) { (void)c; int64_t id = s_next_bidi; s_next_bidi += 4; return id; }
int64_t qc_open_uni(qc_conn_t *c) { (void)c; int64_t id = s_next_uni; s_next_uni += 4; return id; }
int64_t qc_open_uni_cap(qc_conn_t *c, uint32_t cap) { (void)cap; return qc_open_uni(c); }
size_t qc_stream_room(qc_conn_t *c, uint64_t id) { (void)c; (void)id; return 4096; }
void qc_stream_cancel(qc_conn_t *c, uint64_t id, uint64_t code) { (void)c; (void)code; s_gone[s_gone_n++ % 64] = id; }
bool qc_stream_is_open(const qc_conn_t *c, uint64_t id)
{
    (void)c;
    for (int i = 0; i < 64 && i < s_gone_n; i++) {
        if (s_gone[i] == id) return false;
    }
    return true;
}
uint64_t qc_last_rx_us(const qc_conn_t *c) { (void)c; return (uint64_t)fz_now_us; }
int qc_datagram_send(qc_conn_t *c, const uint8_t *d, size_t n) { (void)c; (void)d; (void)n; return 0; }
size_t qc_stream_write(qc_conn_t *c, uint64_t id, const uint8_t *d, size_t n, bool fin)
{
    (void)c; (void)id; (void)d; (void)fin;
    return n;
}

/* --- what the application saw, in order -------------------------------- */

static char s_seen[512];
static moq_state_t s_state;

static void seen(const char *fmt, ...)
{
    size_t at = strlen(s_seen);
    va_list a;
    va_start(a, fmt);
    vsnprintf(s_seen + at, sizeof(s_seen) - at, fmt, a);
    va_end(a);
}

/* The desk is here while the state is PUBLISHER: "+" when it comes, "-"
 * when it goes, as app_moqt.c counts it. */
static void cb_state(void *ctx, moq_state_t st, const char *detail)
{
    (void)ctx; (void)detail;
    if (st == MOQ_STATE_PUBLISHER && s_state != MOQ_STATE_PUBLISHER) seen("+ ");
    if (st != MOQ_STATE_PUBLISHER && s_state == MOQ_STATE_PUBLISHER) seen("- ");
    s_state = st;
}
static void cb_signal(void *ctx, uint64_t g, const uint8_t *d, size_t n)
{
    (void)ctx;
    seen("%.*s/%llu ", (int)n, (const char *)d, (unsigned long long)g);
}
static void cb_pub(void *ctx, bool ok, uint64_t code, const char *why) { (void)ctx; (void)ok; (void)code; (void)why; }
static void cb_goaway(void *ctx, const char *uri, uint64_t ms) { (void)ctx; (void)uri; (void)ms; }
static void cb_reach(void *ctx, bool core, uint64_t ms) { (void)ctx; (void)core; (void)ms; }

/* --- the relay ---------------------------------------------------------- */

static moq_client_t *s_m;
static uint64_t s_relay_uni = 3;                       /* the relay's unidirectional streams */

static size_t vi(uint8_t *o, uint64_t v) { return moq_vi64_put(o, v); }

static void control(uint64_t stream, uint64_t kind, const uint8_t *p, size_t n, bool fin)
{
    uint8_t m[64];
    size_t k = vi(m, kind);
    m[k++] = (uint8_t)(n >> 8);
    m[k++] = (uint8_t)n;
    memcpy(m + k, p, n);
    moq_on_stream_data(s_m, stream, m, k + n, fin);
}

static void subscribe_ok(uint64_t request, uint64_t alias)
{
    uint8_t p[16];
    size_t n = vi(p, alias);
    control(request, 0x4, p, n, false);
}

static void publish_done(uint64_t request, uint64_t streams)
{
    uint8_t p[16];
    size_t n = vi(p, 0x2);                             /* track ended */
    n += vi(p + n, streams);
    control(request, 0xB, p, n, true);
}

/* A signal on its own subgroup stream; `cut`: the header alone first, the
 * object in a second piece. Returns the stream. */
static uint64_t signal_stream(uint64_t alias, uint64_t group, const char *text, bool cut)
{
    uint64_t id = s_relay_uni;
    s_relay_uni += 4;
    uint8_t b[128];
    size_t h = vi(b, 0x30);                            /* subgroup 0, no priority, no properties */
    h += vi(b + h, alias);
    h += vi(b + h, group);
    size_t n = h + vi(b + h, 0);                       /* object 0 */
    n += vi(b + n, strlen(text));
    memcpy(b + n, text, strlen(text));
    n += strlen(text);
    if (cut) {
        moq_on_stream_data(s_m, id, b, h, false);
        moq_on_stream_data(s_m, id, b + h, n - h, true);
    } else {
        moq_on_stream_data(s_m, id, b, n, true);
    }
    return id;
}

static void pass(int64_t ms)
{
    fz_now_us += ms * 1000;
    moq_tick(s_m);
}

static uint64_t s_request;                             /* the incoming track's SUBSCRIBE */

static void start(void)
{
    s_seen[0] = 0;
    s_state = MOQ_STATE_SETUP_SENT;
    s_next_bidi = 0;
    s_next_uni = 2;
    s_relay_uni = 3;
    s_gone_n = 0;
    moq_callbacks_t cb = { cb_state, cb_signal, cb_pub, cb_goaway, cb_reach, NULL };
    s_m = moq_client_new(NULL, "xx/test/doorbell-000000000001", 1, &cb);
    s_request = (uint64_t)s_next_bidi;
    control(s_relay_uni, 0x2F00, NULL, 0, false);      /* the relay's SETUP */
    s_relay_uni += 4;
}

static uint64_t resubscribed(void)
{
    return (uint64_t)s_next_bidi - 4;                  /* the newest request stream */
}

/* --- the cases ---------------------------------------------------------- */

static void early_signal(void)
{
    start();
    CHECK(moq_state(s_m) == MOQ_STATE_WAITING, "waiting for a desk");
    signal_stream(7, 0, "ringing", false);             /* before SUBSCRIBE_OK */
    pass(150);
    subscribe_ok(s_request, 7);
    CHECK(!strcmp(s_seen, "+ ringing/0 "), "a signal before SUBSCRIBE_OK is read after it: \"%s\"", s_seen);
    signal_stream(7, 1, "answer", true);
    CHECK(!strcmp(s_seen, "+ ringing/0 answer/1 "), "then the next: \"%s\"", s_seen);
    moq_client_free(s_m);
}

static void early_signal_of_another_track(void)
{
    start();
    signal_stream(5, 0, "stray", false);
    subscribe_ok(s_request, 7);
    CHECK(!strcmp(s_seen, "+ "), "a held signal of another alias is not taken: \"%s\"", s_seen);
    moq_slots_t sl;
    moq_slots(s_m, &sl);
    CHECK(sl.subgroups == 0, "and its slot is free: %d", sl.subgroups);
    moq_client_free(s_m);
}

static void late_end(void)
{
    start();
    subscribe_ok(s_request, 7);
    signal_stream(7, 0, "answer", false);
    signal_stream(7, 1, "attention", false);
    publish_done(s_request, 3);                        /* the `end` still on its way */
    CHECK(!strcmp(s_seen, "+ answer/0 attention/1 "), "the desk is not gone before its last signal: \"%s\"", s_seen);
    CHECK(resubscribed() != s_request, "subscribed again at once");
    pass(60);
    signal_stream(7, 2, "end", true);
    CHECK(!strcmp(s_seen, "+ answer/0 attention/1 end/2 - "), "the late signal is taken, then the desk is gone: \"%s\"",
          s_seen);
    moq_client_free(s_m);
}

static void late_end_cut(void)
{
    start();
    subscribe_ok(s_request, 7);
    signal_stream(7, 0, "answer", false);
    uint64_t id = s_relay_uni;
    s_relay_uni += 4;
    uint8_t b[32];
    size_t h = vi(b, 0x30);
    h += vi(b + h, 7);
    h += vi(b + h, 1);
    moq_on_stream_data(s_m, id, b, h, false);          /* the header of `end` */
    publish_done(s_request, 2);                        /* all counted, one not yet read */
    CHECK(!strcmp(s_seen, "+ answer/0 "), "a counted stream not yet read is waited for: \"%s\"", s_seen);
    size_t n = vi(b, 0);
    n += vi(b + n, 3);
    memcpy(b + n, "end", 3);
    moq_on_stream_data(s_m, id, b, n + 3, true);
    CHECK(!strcmp(s_seen, "+ answer/0 end/1 - "), "then taken, then the desk is gone: \"%s\"", s_seen);
    moq_client_free(s_m);
}

static void all_came(void)
{
    start();
    subscribe_ok(s_request, 7);
    signal_stream(7, 0, "answer", false);
    signal_stream(7, 1, "end", false);
    publish_done(s_request, 2);
    CHECK(!strcmp(s_seen, "+ answer/0 end/1 - "), "all streams came: the desk is gone at once: \"%s\"", s_seen);
    moq_client_free(s_m);
}

static void never_came(void)
{
    start();
    subscribe_ok(s_request, 7);
    signal_stream(7, 0, "answer", false);
    publish_done(s_request, 2);
    pass(1900);
    CHECK(!strcmp(s_seen, "+ answer/0 "), "1.9 s: still waiting for the counted stream: \"%s\"", s_seen);
    pass(200);
    CHECK(!strcmp(s_seen, "+ answer/0 - "), "2 s: the desk is gone: \"%s\"", s_seen);
    signal_stream(7, 1, "end", false);
    CHECK(!strcmp(s_seen, "+ answer/0 - "), "a signal after that is not taken: \"%s\"", s_seen);
    moq_client_free(s_m);
}

static void next_desk_while_waiting(void)
{
    start();
    subscribe_ok(s_request, 7);
    signal_stream(7, 0, "answer", false);
    publish_done(s_request, 2);
    subscribe_ok(resubscribed(), 9);                   /* another desk took the track */
    CHECK(!strcmp(s_seen, "+ answer/0 - + "), "the first desk goes, then the next comes: \"%s\"", s_seen);
    signal_stream(9, 0, "ringing", false);
    CHECK(!strcmp(s_seen, "+ answer/0 - + ringing/0 "), "the next desk's signal: \"%s\"", s_seen);
    CHECK(moq_state(s_m) == MOQ_STATE_PUBLISHER, "a publisher is here");
    moq_client_free(s_m);
}

static void early_signal_while_waiting(void)
{
    start();
    subscribe_ok(s_request, 7);
    publish_done(s_request, 1);                        /* the desk's one stream not yet here */
    signal_stream(9, 0, "ringing", false);             /* the next desk's, before its SUBSCRIBE_OK */
    signal_stream(7, 0, "end", false);                 /* the first desk's */
    subscribe_ok(resubscribed(), 9);
    CHECK(!strcmp(s_seen, "+ end/0 - + ringing/0 "), "each desk's signal in its place: \"%s\"", s_seen);
    moq_client_free(s_m);
}

int main(void)
{
    early_signal();
    early_signal_of_another_track();
    late_end();
    late_end_cut();
    all_came();
    never_came();
    next_desk_while_waiting();
    early_signal_while_waiting();
    printf("moq: %d checks, %d failed\n", s_checks, s_fail);
    return s_fail != 0;
}
