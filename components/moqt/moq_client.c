#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "moq.h"

static const char *TAG = "moq";

#define MSG_SETUP          0x2F00
#define MSG_GOAWAY         0x10
#define MSG_SUBSCRIBE      0x3
#define MSG_SUBSCRIBE_OK   0x4
#define MSG_REQUEST_ERROR  0x5
#define MSG_REQUEST_OK     0x7
#define MSG_PUBLISH_DONE   0xB
#define MSG_PUBLISH        0x1D
#define MSG_FETCH          0x16
#define MSG_FETCH_OK       0x18
#define FETCH_STREAM       0x05
#define FETCH_STANDALONE   0x1

#define OPT_CONNECT_COUNT  0x3F02     /* daphnis moqt-location CONNECT_COUNT_OPTION */
#define OPT_REACH          0x3F08     /* daphnis REACH_OPTION: send us REACH */
#define OPT_MOVE           0x3F0A     /* daphnis MOVE_OPTION: a move, keep the older session */
#define OPT_TIME           0x3F0E     /* daphnis TIME_OPTION: the relay's clock, Unix ms */
#define MSG_REACH          0x3F10     /* daphnis, outside the draft */
#define OPT_IMPLEMENTATION 0x07
#define PARAM_RENDEZVOUS   0x04
#define RENDEZVOUS_MS      (1ULL << 40)
#define ERR_NOT_SUPPORTED  0x3
#define RELAY_NS           ".relay"   /* daphnis moqt-location RELAY_NAMESPACE */

#define MAX_TRACKED 32      /* QUIC lets the relay open 24 + 4 streams */
#define BUF_CAP     2048
#define OUT_ALIAS   1

enum { ST_NONE, ST_PEER_CTRL, ST_REQ_IN, ST_REQ_OUT, ST_SUBGROUP, ST_PEER_REQ, ST_IGNORE,
       ST_MEDIA_SUB, ST_MEDIA_PUB, ST_FETCH_REQ, ST_FETCH_DATA };

/* FETCH data stream serialization flags (draft 11.4.4.1, daphnis data.rs) */
#define FB_SUBGROUP_MODE  0x03
#define FB_OBJECT_DELTA   0x04
#define FB_GROUP_DELTA    0x08
#define FB_PRIORITY       0x10
#define FB_PROPERTIES     0x20
#define FB_DATAGRAM       0x40
#define FB_END_NONEXISTENT 0x8C
#define FB_END_UNKNOWN    0x10C

#define DG_PROPERTIES     0x01
#define DG_END_OF_GROUP   0x02
#define DG_ZERO_OBJECT_ID 0x04
#define DG_DEFAULT_PRIO   0x08
#define DG_STATUS         0x20
#define PUBLISH_DONE_TRACK_ENDED 0x2
#define RESET_CANCELLED   0x1            /* daphnis reset::CANCELLED */
#define MEDIA_RETRY_US    (1000 * 1000LL) /* after a refused media subscription */
#define PREV_WATCH_US     (5000 * 1000LL) /* signals of an ended incoming track still logged */
/* On a slow line a desk's signal stream can pass the control message it
 * belongs with: one comes before the relay's SUBSCRIBE_OK names its alias
 * (held, HELD_MAX at most, until it does), and the last can come after the
 * PUBLISH_DONE that ends the desk's track, which counts the streams the
 * relay sent: the desk is counted gone only when they have come, or after
 * DRAIN_US. */
#define HELD_MAX          4
#define DRAIN_US          (2000 * 1000LL)
/* Ending what a call used: a stream we finished is given GRACE_US to
 * close nicely (QUIC sends again what is lost), then it is dropped. A
 * relay's stream that belongs to nothing any more is dropped after GRACE_US
 * without data; a subgroup whose header never came, an ignored stream or a
 * refused request after DEAD_US without data (a subgroup of a live track
 * never by time). Both count only
 * while the connection brings packets, so a cut line drops nothing. */
#define GRACE_US          (3000 * 1000LL)
#define DEAD_US           (10000 * 1000LL)
#define LINGER_MAX        24

typedef struct {
    bool used, wanted;
    char track[24];
    int64_t stream;
    int64_t retry_at_us;
    bool alias_known;
    uint64_t alias;
    moq_media_fn fn;
    moq_media_part_fn part;     /* large objects in pieces */
    void *ctx;
    int keep;                   /* subgroups kept open at most, 0 all */
    uint32_t stopped;           /* subgroups stopped for a newer one */
    bool relay;                 /* `.relay/<track>`: no rendezvous, asked once */
    bool asked;                 /* its SUBSCRIBE went out */
} media_sub_t;

typedef struct {
    bool used;
    char track[24];
    int64_t stream;
    uint64_t alias;
    moq_pub_state_t state;
} media_pub_t;

/* The one fetch (moq_fetch). */
typedef struct {
    bool active;
    uint64_t request_id;
    int64_t req_stream, data_stream;
    bool header_done, any_item;
    uint64_t prior_group, prior_object, last_subgroup;
    uint8_t last_priority;
    uint64_t group, object, total, off;     /* the object being handed over */
    bool in_object;
    moq_fetch_piece_fn piece;
    moq_fetch_done_fn done;
    void *ctx;
} fetch_t;

typedef struct {
    bool used;
    uint64_t id;
    int kind;
    int slot;                   /* media sub or pub index */
    int64_t seen_us;            /* created or last data */
    uint8_t buf[BUF_CAP];
    size_t len;
    /* subgroup parsing */
    bool header_done;
    uint64_t alias, group;
    bool has_props;
    bool any_object;
    uint64_t prev_object;
    /* an object being handed over in pieces */
    int part_sub;               /* media sub slot, -1 none */
    uint64_t obj_total, obj_off;
    bool held;                  /* alias not yet known: kept unread */
    bool fin;                   /* the stream ended while held */
} track_t;

struct moq_client {
    qc_conn_t *qc;
    moq_callbacks_t cb;
    char name[96];
    char out_name[32];          /* `out.<connect count>`, see moq_out_suffix */
    uint8_t ns[160];            /* encoded namespace */
    size_t ns_len;
    uint64_t connect_count;
    bool move;                    /* SETUP says MOVE_OPTION */
    bool has_time;                /* the relay's SETUP said its time */
    uint64_t relay_time_ms;
    bool in_retry;                /* the incoming track's SUBSCRIBE could not go out yet */
    moq_state_t state;
    uint64_t next_request;
    int64_t in_stream;          /* our waiting SUBSCRIBE */
    uint64_t in_alias;
    bool in_alias_known;
    uint32_t in_subgroups;        /* subgroups seen on the incoming track since its SUBSCRIBE_OK */
    uint64_t in_prev_alias;       /* the incoming track a publisher just ended, for a few seconds: */
    int64_t in_prev_until_us;     /* signals still coming on it are logged (0: none) */
    bool draining;                /* the desk's track ended, its last counted streams still coming: */
    uint64_t drain_alias;         /* its signals are still taken, and the application */
    uint64_t drain_count;         /* still sees the desk here */
    uint64_t drain_got;
    int64_t drain_until_us;
    bool release_due;             /* a SUBSCRIBE_OK came: held subgroups to be read */
    int64_t out_stream;         /* our PUBLISH */
    bool out_ok, out_refused;
    uint64_t out_group;
    uint8_t pending[1024];      /* one signal waiting for PUBLISH_OK */
    size_t pending_len;
    bool has_pending;
    track_t tracks[MAX_TRACKED];
    struct { uint64_t id; int64_t drop_at; } linger[LINGER_MAX];   /* finished, closing nicely */
    int linger_n;
    int64_t slot_log_us;        /* the last "no slot" line, at most one a second */
    media_sub_t subs[MOQ_MEDIA_MAX];
    media_pub_t pubs[MOQ_MEDIA_MAX];
    fetch_t fetch;
};

/* --- vi64 -------------------------------------------------------------- */

size_t moq_vi64_put(uint8_t *out, uint64_t v)
{
    size_t n = v <= 0x7F ? 1 : v <= 0x3FFF ? 2 : v <= 0x1FFFFF ? 3 : v <= 0x0FFFFFFF ? 4 :
               v <= 0x7FFFFFFFFULL ? 5 : v <= 0x3FFFFFFFFFFULL ? 6 : v <= 0x1FFFFFFFFFFFFULL ? 7 :
               v <= 0xFFFFFFFFFFFFFFULL ? 8 : 9;
    if (n == 9) {
        out[0] = 0xFF;
        for (int i = 0; i < 8; i++) out[1 + i] = (uint8_t)(v >> (56 - 8 * i));
        return 9;
    }
    for (size_t i = 0; i < n; i++) out[n - 1 - i] = (uint8_t)(v >> (8 * i));
    out[0] |= (uint8_t)~(0xFFu >> (n - 1));
    return n;
}

int moq_vi64_get(const uint8_t *in, size_t len, uint64_t *v)
{
    if (!len) return 0;
    int n = 1;
    while (n < 9 && (in[0] & (0x80 >> (n - 1)))) n++;
    if ((size_t)n > len) return 0;
    if (n == 9) {
        uint64_t x = 0;
        for (int i = 1; i < 9; i++) x = (x << 8) | in[i];
        *v = x;
        return 9;
    }
    uint64_t x = in[0] & (uint8_t)(0xFFu >> n);
    for (int i = 1; i < n; i++) x = (x << 8) | in[i];
    *v = x;
    return n;
}

typedef struct {
    const uint8_t *p;
    size_t len, pos;
    bool bad;
} rd_t;

static uint64_t rv(rd_t *r)
{
    uint64_t v = 0;
    int n = moq_vi64_get(r->p + r->pos, r->len - r->pos, &v);
    if (!n) { r->bad = true; return 0; }
    r->pos += n;
    return v;
}

/* `n` as read from the wire: compared with what is left, never added to
 * pos, so a huge length cannot wrap the check (found by fuzzing). */
static const uint8_t *rb(rd_t *r, uint64_t n)
{
    if (r->bad || n > r->len - r->pos) { r->bad = true; return NULL; }
    const uint8_t *p = r->p + r->pos;
    r->pos += n;
    return p;
}

/* --- message framing --------------------------------------------------- */

/* Frame: type, 16-bit length, payload. */
static size_t frame(uint8_t *out, uint64_t kind, const uint8_t *payload, size_t len)
{
    size_t n = moq_vi64_put(out, kind);
    out[n++] = (uint8_t)(len >> 8);
    out[n++] = (uint8_t)len;
    memcpy(out + n, payload, len);
    return n + len;
}

static size_t put_prefixed(uint8_t *out, const void *d, size_t len)
{
    size_t n = moq_vi64_put(out, len);
    memcpy(out + n, d, len);
    return n + len;
}

static void set_state(moq_client_t *m, moq_state_t st, const char *detail)
{
    m->state = st;
    if (st == MOQ_STATE_FAILED) m->draining = false;
    if (m->draining) return;                           /* said when the desk's last signals came */
    if (m->cb.state) m->cb.state(m->cb.ctx, st, detail);
}

static track_t *track_for(moq_client_t *m, uint64_t id, bool create, int kind)
{
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (m->tracks[i].used && m->tracks[i].id == id) return &m->tracks[i];
    }
    if (!create) return NULL;
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (!m->tracks[i].used) {
            memset(&m->tracks[i], 0, sizeof(track_t));
            m->tracks[i].used = true;
            m->tracks[i].id = id;
            m->tracks[i].kind = kind;
            m->tracks[i].seen_us = esp_timer_get_time();
            return &m->tracks[i];
        }
    }
    return NULL;
}

/* A missing slot is said, not swallowed; one line a second. */
static bool slot_log_due(moq_client_t *m)
{
    int64_t now = esp_timer_get_time();
    if (now - m->slot_log_us < 1000000) return false;
    m->slot_log_us = now;
    return true;
}

/* Drops a stream now: its data thrown away, its slot freed, and the
 * track that read it. */
static void drop_stream(moq_client_t *m, uint64_t id)
{
    qc_stream_cancel(m->qc, id, RESET_CANCELLED);
    track_t *t = track_for(m, id, false, ST_NONE);
    if (t) t->used = false;
}

/* A stream we have finished: it closes nicely or is dropped after GRACE_US. */
void moq_linger(moq_client_t *m, int64_t id)
{
    if (id < 0 || !qc_stream_is_open(m->qc, (uint64_t)id)) return;
    for (int i = 0; i < m->linger_n; i++) {
        if (m->linger[i].id == (uint64_t)id) return;
    }
    if (m->linger_n == LINGER_MAX) {                   /* full: the oldest goes now */
        drop_stream(m, m->linger[0].id);
        memmove(m->linger, m->linger + 1, (LINGER_MAX - 1) * sizeof(m->linger[0]));
        m->linger_n--;
    }
    m->linger[m->linger_n].id = (uint64_t)id;
    m->linger[m->linger_n].drop_at = esp_timer_get_time() + GRACE_US;
    m->linger_n++;
}

/* --- requests ---------------------------------------------------------- */

static void send_setup(moq_client_t *m)
{
    int64_t id = qc_open_uni(m->qc);
    if (id < 0) {
        set_state(m, MOQ_STATE_FAILED, "no control stream");
        return;
    }
    /* options as key-value pairs in ascending type order, delta-coded */
    uint8_t opts[64], msg[96];
    size_t n = 0;
    static const char impl[] = "portalis";
    n += moq_vi64_put(opts + n, OPT_IMPLEMENTATION);                    /* odd: bytes */
    n += put_prefixed(opts + n, impl, sizeof(impl) - 1);
    n += moq_vi64_put(opts + n, OPT_CONNECT_COUNT - OPT_IMPLEMENTATION); /* even: integer */
    n += moq_vi64_put(opts + n, m->connect_count);
    n += moq_vi64_put(opts + n, OPT_REACH - OPT_CONNECT_COUNT);         /* even: integer */
    n += moq_vi64_put(opts + n, 1);
    if (m->move) {
        n += moq_vi64_put(opts + n, OPT_MOVE - OPT_REACH);              /* even: integer */
        n += moq_vi64_put(opts + n, 1);
    }
    size_t len = frame(msg, MSG_SETUP, opts, n);
    qc_stream_write(m->qc, (uint64_t)id, msg, len, false);
    set_state(m, MOQ_STATE_SETUP_SENT, "SETUP sent");
}

static void send_subscribe_in(moq_client_t *m)
{
    int64_t id = qc_open_bidi(m->qc);
    if (id < 0) {
        /* No stream now (all slots busy, or the relay's credit used up):
         * again at the next tick; the session stays (a flood of
         * late streams after heavy loss ended it here). */
        m->in_retry = true;
        return;
    }
    m->in_retry = false;
    uint8_t body[256], msg[300];
    size_t n = 0;
    n += moq_vi64_put(body + n, m->next_request);
    m->next_request += 2;
    memcpy(body + n, m->ns, m->ns_len);
    n += m->ns_len;
    n += put_prefixed(body + n, "in", 2);
    n += moq_vi64_put(body + n, 1);                    /* one parameter */
    n += moq_vi64_put(body + n, PARAM_RENDEZVOUS);
    n += moq_vi64_put(body + n, RENDEZVOUS_MS);
    size_t len = frame(msg, MSG_SUBSCRIBE, body, n);
    qc_stream_write(m->qc, (uint64_t)id, msg, len, false);
    if (!track_for(m, (uint64_t)id, true, ST_REQ_IN)) {
        if (slot_log_due(m)) ESP_LOGW(TAG, "incoming track: no slot free for the SUBSCRIBE; again at the next tick");
        qc_stream_cancel(m->qc, (uint64_t)id, RESET_CANCELLED);
        m->in_retry = true;
        return;
    }
    m->in_stream = id;
    m->in_alias_known = false;
    set_state(m, MOQ_STATE_WAITING, "waiting SUBSCRIBE for the incoming track");
}

/* SUBSCRIBE `<device>/<track>` with rendezvous on a new request stream;
 * `relay`: `.relay/<track>`, a track the relay serves itself, without. */
static int64_t send_subscribe(moq_client_t *m, const char *track, bool relay)
{
    int64_t id = qc_open_bidi(m->qc);
    if (id < 0) return -1;
    uint8_t body[256], msg[300];
    size_t n = 0;
    n += moq_vi64_put(body + n, m->next_request);
    m->next_request += 2;
    if (relay) {
        n += moq_vi64_put(body + n, 1);                /* one field */
        n += put_prefixed(body + n, RELAY_NS, sizeof(RELAY_NS) - 1);
    } else {
        memcpy(body + n, m->ns, m->ns_len);
        n += m->ns_len;
    }
    n += put_prefixed(body + n, track, strlen(track));
    if (relay) {
        n += moq_vi64_put(body + n, 0);                /* no parameters */
    } else {
        n += moq_vi64_put(body + n, 1);
        n += moq_vi64_put(body + n, PARAM_RENDEZVOUS);
        n += moq_vi64_put(body + n, RENDEZVOUS_MS);
    }
    size_t len = frame(msg, MSG_SUBSCRIBE, body, n);
    qc_stream_write(m->qc, (uint64_t)id, msg, len, false);
    return id;
}

static int64_t send_publish(moq_client_t *m, const char *track, uint64_t alias)
{
    int64_t id = qc_open_bidi(m->qc);
    if (id < 0) return -1;
    uint8_t body[256], msg[300];
    size_t n = 0;
    n += moq_vi64_put(body + n, m->next_request);
    m->next_request += 2;
    memcpy(body + n, m->ns, m->ns_len);
    n += m->ns_len;
    n += put_prefixed(body + n, track, strlen(track));
    n += moq_vi64_put(body + n, alias);
    n += moq_vi64_put(body + n, 0);                    /* no parameters, no properties */
    size_t len = frame(msg, MSG_PUBLISH, body, n);
    qc_stream_write(m->qc, (uint64_t)id, msg, len, false);
    return id;
}

static void send_publish_out(moq_client_t *m)
{
    int64_t id = qc_open_bidi(m->qc);
    if (id < 0) {
        if (slot_log_due(m)) ESP_LOGW(TAG, "signal track: no stream free for the PUBLISH");
        return;
    }
    uint8_t body[256], msg[300];
    size_t n = 0;
    n += moq_vi64_put(body + n, m->next_request);
    m->next_request += 2;
    memcpy(body + n, m->ns, m->ns_len);
    n += m->ns_len;
    n += put_prefixed(body + n, m->out_name, strlen(m->out_name));
    n += moq_vi64_put(body + n, OUT_ALIAS);
    n += moq_vi64_put(body + n, 0);                    /* no parameters, no properties */
    size_t len = frame(msg, MSG_PUBLISH, body, n);
    qc_stream_write(m->qc, (uint64_t)id, msg, len, false);
    if (!track_for(m, (uint64_t)id, true, ST_REQ_OUT)) {
        if (slot_log_due(m)) ESP_LOGW(TAG, "signal track: no slot free for the PUBLISH");
        qc_stream_cancel(m->qc, (uint64_t)id, RESET_CANCELLED);
        return;
    }
    m->out_stream = id;
    m->out_ok = m->out_refused = false;
}

/* One signal: one object, in its own group, on its own subgroup stream. */
static int send_object(moq_client_t *m, const uint8_t *d, size_t len)
{
    int64_t id = qc_open_uni(m->qc);
    if (id < 0) return -1;
    uint8_t hdr[32];
    size_t n = 0;
    /* ALWAYS 0x10 | END_OF_GROUP 0x08 | DEFAULT_PRIORITY 0x20 | FIRST_OBJECT 0x40, subgroup 0 */
    n += moq_vi64_put(hdr + n, 0x10 | 0x08 | 0x20 | 0x40);
    n += moq_vi64_put(hdr + n, OUT_ALIAS);
    n += moq_vi64_put(hdr + n, m->out_group++);
    n += moq_vi64_put(hdr + n, 0);                     /* object id 0 */
    n += moq_vi64_put(hdr + n, len);
    qc_stream_write(m->qc, (uint64_t)id, hdr, n, false);
    qc_stream_write(m->qc, (uint64_t)id, d, len, true);
    return 0;
}

static void refuse_request(moq_client_t *m, uint64_t stream)
{
    uint8_t body[32], msg[40];
    size_t n = 0;
    n += moq_vi64_put(body + n, ERR_NOT_SUPPORTED);
    n += moq_vi64_put(body + n, 0);
    n += put_prefixed(body + n, "not supported", 13);
    size_t len = frame(msg, MSG_REQUEST_ERROR, body, n);
    qc_stream_write(m->qc, stream, msg, len, true);
}

/* --- fetch ------------------------------------------------------------- */

/* Ends the fetch: frees its streams and reports, once. */
static void fetch_finish(moq_client_t *m, bool ok, uint64_t code, const char *why)
{
    fetch_t *f = &m->fetch;
    if (!f->active) return;
    f->active = false;
    for (int i = 0; i < MAX_TRACKED; i++) {
        track_t *t = &m->tracks[i];
        if (t->used && (t->kind == ST_FETCH_REQ || t->kind == ST_FETCH_DATA)) {
            t->used = false;
            if (t->kind == ST_FETCH_DATA) moq_linger(m, (int64_t)t->id);
        }
    }
    /* The request stream stays ours after FETCH_OK: finish it here, or it
     * is held for the session. */
    if (f->req_stream >= 0) {
        qc_stream_write(m->qc, (uint64_t)f->req_stream, NULL, 0, true);
        moq_linger(m, f->req_stream);
    }
    if (f->done) f->done(f->ctx, ok, code, why);
}

/* Items on the fetch's data stream; returns bytes used. Object payloads go
 * to the application as they come, so an object may be any size. */
static size_t parse_fetch(moq_client_t *m, track_t *t)
{
    fetch_t *f = &m->fetch;
    size_t pos = 0;
    if (!f->header_done) {
        rd_t r = { t->buf, t->len, 0, false };
        rv(&r);                                        /* FETCH_STREAM, checked by the caller */
        uint64_t req = rv(&r);
        if (r.bad) return 0;
        if (!f->active || req != f->request_id) {
            t->kind = ST_IGNORE;
            return t->len;
        }
        f->header_done = true;
        f->data_stream = (int64_t)t->id;
        pos = r.pos;
    }
    while (pos < t->len) {
        if (f->in_object) {
            size_t n = t->len - pos;
            if (n > f->total - f->off) n = (size_t)(f->total - f->off);
            if (f->piece) f->piece(f->ctx, f->group, f->object, (size_t)f->total, (size_t)f->off, t->buf + pos, n);
            if (!f->active) return t->len;             /* cancelled by the application */
            f->off += n;
            pos += n;
            if (f->off == f->total) f->in_object = false;
            continue;
        }
        rd_t r = { t->buf, t->len, pos, false };
        uint64_t flags = rv(&r);
        if (r.bad) break;
        bool end_of_range = flags == FB_END_NONEXISTENT || flags == FB_END_UNKNOWN;
        if (!end_of_range && flags > 0x7F) {
            fetch_finish(m, false, 0, "bad fetch item");
            return t->len;
        }
        bool first = !f->any_item;
        if (first && (flags & (FB_GROUP_DELTA | FB_OBJECT_DELTA)) != (FB_GROUP_DELTA | FB_OBJECT_DELTA)) {
            fetch_finish(m, false, 0, "first fetch item refers to a prior one");
            return t->len;
        }
        uint64_t group = f->prior_group;
        if (flags & FB_GROUP_DELTA) {
            uint64_t d = rv(&r);
            group = first ? d : f->prior_group + d + 1;   /* ascending: our fetches ask so */
        }
        if (end_of_range) {
            uint64_t object = rv(&r);
            if (r.bad) break;
            f->prior_group = group;
            f->prior_object = object;
            f->any_item = true;
            pos = r.pos;
            continue;
        }
        if (!(flags & FB_DATAGRAM)) {
            switch (flags & FB_SUBGROUP_MODE) {
            case 0: f->last_subgroup = 0; break;
            case 1: break;
            case 2: f->last_subgroup++; break;
            default: f->last_subgroup = rv(&r); break;
            }
        }
        uint64_t object;
        if (flags & FB_OBJECT_DELTA) {
            uint64_t d = rv(&r);
            object = (flags & FB_GROUP_DELTA) ? d : f->prior_object + d;
        } else {
            object = f->prior_object + 1;
        }
        if (flags & FB_PRIORITY) {
            const uint8_t *p = rb(&r, 1);
            if (p) f->last_priority = *p;
        }
        if (flags & FB_PROPERTIES) {
            uint64_t pl = rv(&r);
            rb(&r, pl);
        }
        uint64_t len = rv(&r);
        if (r.bad) break;                              /* the item's header is not all here yet */
        f->prior_group = group;
        f->prior_object = object;
        f->any_item = true;
        f->group = group;
        f->object = object;
        f->total = len;
        f->off = 0;
        f->in_object = len > 0;
        pos = r.pos;
        if (len == 0 && f->piece) f->piece(f->ctx, group, object, 0, 0, NULL, 0);
    }
    return pos;
}

/* --- incoming ---------------------------------------------------------- */

/* A request is over: close our side of its stream too, so QUIC can free
 * the stream, and release its slot. */
static void end_request(moq_client_t *m, track_t *t)
{
    qc_stream_write(m->qc, t->id, NULL, 0, true);
    t->used = false;
    moq_linger(m, (int64_t)t->id);                     /* the relay finishes its side, or it is dropped */
}

static void on_request_error(moq_client_t *m, track_t *t, rd_t *r)
{
    uint64_t code = rv(r);
    rv(r);                                             /* retry interval */
    uint64_t rl = rv(r);
    const uint8_t *reason = rb(r, rl);
    char why[64] = "";
    if (reason) snprintf(why, sizeof(why), "%.*s", (int)(rl < 63 ? rl : 63), reason);
    if (t->kind == ST_MEDIA_SUB) {
        ESP_LOGW(TAG, "%s%s refused: 0x%llx %s", m->subs[t->slot].relay ? "subscription " RELAY_NS "/" : "media subscription ",
                 m->subs[t->slot].track, (unsigned long long)code, why);
        m->subs[t->slot].stream = -1;
        m->subs[t->slot].retry_at_us = esp_timer_get_time() + MEDIA_RETRY_US;
    } else if (t->kind == ST_MEDIA_PUB) {
        m->pubs[t->slot].state = MOQ_PUB_REFUSED;
        m->pubs[t->slot].stream = -1;
    } else if (t->kind == ST_REQ_IN) {
        ESP_LOGW(TAG, "incoming track refused: 0x%llx %s", (unsigned long long)code, why);
        set_state(m, MOQ_STATE_FAILED, why);
        m->in_stream = -1;
    } else if (t->kind == ST_FETCH_REQ) {
        ESP_LOGW(TAG, "fetch refused: 0x%llx %s", (unsigned long long)code, why);
        fetch_finish(m, false, code, why);
    } else if (t->kind == ST_REQ_OUT) {
        m->out_refused = true;
        m->out_stream = -1;
        m->has_pending = false;
        if (m->cb.publish_result) m->cb.publish_result(m->cb.ctx, false, code, why);
    }
}

/* The relay's SETUP options: key-value pairs to the end, delta-coded
 * types, an even type an integer, an odd one bytes with their length. Only
 * the time is kept; a broken list keeps what came before the break. */
static void read_setup_options(moq_client_t *m, rd_t *r)
{
    uint64_t type = 0;
    while (r->pos < r->len && !r->bad) {
        uint64_t delta = rv(r);
        if (r->bad || delta > UINT64_MAX - type) return;
        type += delta;
        if (type % 2 == 0) {
            uint64_t v = rv(r);
            if (!r->bad && type == OPT_TIME) {
                m->relay_time_ms = v;
                m->has_time = true;
            }
        } else {
            rb(r, rv(r));
        }
    }
}

static void drain_end(moq_client_t *m, const char *why);

/* Complete control messages in a buffer; returns bytes used. */
static size_t parse_messages(moq_client_t *m, track_t *t)
{
    size_t pos = 0;
    while (pos < t->len) {
        uint64_t kind;
        int n = moq_vi64_get(t->buf + pos, t->len - pos, &kind);
        if (!n || pos + n + 2 > t->len) break;
        size_t plen = ((size_t)t->buf[pos + n] << 8) | t->buf[pos + n + 1];
        if (pos + n + 2 + plen > t->len) break;
        rd_t r = { t->buf + pos + n + 2, plen, 0, false };
        switch (kind) {
        case MSG_SETUP:
            if (t->kind == ST_PEER_CTRL && m->state == MOQ_STATE_SETUP_SENT) {
                read_setup_options(m, &r);
                set_state(m, MOQ_STATE_READY, "relay SETUP received");
                send_subscribe_in(m);
            }
            break;
        case MSG_REACH:
            if (t->kind == ST_PEER_CTRL) {
                const uint8_t *core = rb(&r, 1);
                uint64_t ms = rv(&r);
                if (core && !r.bad && *core <= 1 && m->cb.reach) m->cb.reach(m->cb.ctx, *core == 1, ms);
            }
            break;
        case MSG_GOAWAY: {
            uint64_t ul = rv(&r);
            const uint8_t *uri = rb(&r, ul);
            uint64_t timeout = rv(&r);
            char u[256] = "";                          /* the relay network's URIs fit 255 bytes */
            if (uri) snprintf(u, sizeof(u), "%.*s", (int)(ul < 255 ? ul : 255), uri);
            ESP_LOGW(TAG, "GOAWAY to \"%s\", %llu ms", u, (unsigned long long)timeout);
            if (m->cb.goaway) m->cb.goaway(m->cb.ctx, u, timeout);
            break;
        }
        case MSG_SUBSCRIBE_OK:
            if (t->kind == ST_MEDIA_SUB) {
                media_sub_t *s = &m->subs[t->slot];
                s->alias = rv(&r);
                s->alias_known = !r.bad;
                ESP_LOGI(TAG, "%s%s: %s (alias %llu)", s->relay ? RELAY_NS "/" : "media ", s->track,
                         s->relay ? "the relay serves it" : "a publisher joined", (unsigned long long)s->alias);
                m->release_due = true;
            } else if (t->kind == ST_REQ_IN) {
                /* the desk before goes first: the application sees it leave */
                if (m->draining) drain_end(m, "publisher left; another joined");
                m->in_alias = rv(&r);
                m->in_alias_known = !r.bad;
                m->in_subgroups = 0;
                m->release_due = true;
                set_state(m, MOQ_STATE_PUBLISHER, "a publisher joined the incoming track");
            }
            break;
        case MSG_REQUEST_OK:
            if (t->kind == ST_MEDIA_PUB) {
                m->pubs[t->slot].state = MOQ_PUB_LIVE;
            } else if (t->kind == ST_REQ_OUT) {
                m->out_ok = true;
                if (m->cb.publish_result) m->cb.publish_result(m->cb.ctx, true, 0, "");
                if (m->has_pending) {
                    send_object(m, m->pending, m->pending_len);
                    m->has_pending = false;
                }
            }
            break;
        case MSG_REQUEST_ERROR:
            on_request_error(m, t, &r);
            break;
        case MSG_FETCH_OK:
            if (t->kind == ST_FETCH_REQ) ESP_LOGD(TAG, "fetch accepted");
            break;
        case MSG_PUBLISH_DONE:
            if (t->kind == ST_MEDIA_SUB) {
                m->subs[t->slot].alias_known = false;
                m->subs[t->slot].stream = -1;
                end_request(m, t);                     /* resubscribed in moq_media_tick */
                return t->len;
            } else if (t->kind == ST_MEDIA_PUB) {
                m->pubs[t->slot].state = MOQ_PUB_ENDED;
                m->pubs[t->slot].stream = -1;
                end_request(m, t);
                return t->len;
            } else if (t->kind == ST_REQ_IN) {
                /* The publisher ended: subscribe again at once, so the next
                 * desk finds the track waiting (daphnis moqt-leg 4.2), but
                 * take this desk's signals until the streams the relay
                 * counts have come (drain_check). */
                rv(&r);                                /* status */
                uint64_t count = rv(&r);
                if (!r.bad && m->in_alias_known) {
                    m->draining = true;
                    m->drain_alias = m->in_alias;
                    m->drain_count = count;
                    m->drain_got = m->in_subgroups;
                    m->drain_until_us = esp_timer_get_time() + DRAIN_US;
                    if (count > m->in_subgroups) {
                        ESP_LOGW(TAG, "incoming track ended after %lu of its %llu streams; the rest waited for",
                                 (unsigned long)m->in_subgroups, (unsigned long long)count);
                    }
                }
                set_state(m, MOQ_STATE_READY, "publisher left; subscribing again");
                end_request(m, t);
                send_subscribe_in(m);
                return t->len;
            } else if (t->kind == ST_REQ_OUT) {
                m->out_ok = false;
                m->out_stream = -1;
                end_request(m, t);
                return t->len;
            }
            break;
        default:
            if (t->kind == ST_PEER_REQ) {
                refuse_request(m, t->id);
                t->kind = ST_IGNORE;
                return t->len;
            }
            ESP_LOGD(TAG, "message 0x%llx ignored", (unsigned long long)kind);
            break;
        }
        pos += n + 2 + plen;
    }
    return pos;
}

static void keep_newest(moq_client_t *m, int sub, const track_t *begun);

/* Our SUBSCRIBE for the incoming track waits for its SUBSCRIBE_OK. */
static bool in_waiting(const moq_client_t *m)
{
    return m->state == MOQ_STATE_WAITING && m->in_stream >= 0 && !m->in_alias_known;
}

static int held_count(const moq_client_t *m)
{
    int n = 0;
    for (int i = 0; i < MAX_TRACKED; i++) n += m->tracks[i].used && m->tracks[i].held;
    return n;
}

/* A subgroup's alias, once known: a media subscription's, the incoming
 * track's, or the ended one's while its last streams come or are logged.
 * False: no subscription names it (yet). */
static bool subgroup_bind(moq_client_t *m, track_t *t)
{
    int sub = -1;
    for (int i = 0; i < MOQ_MEDIA_MAX; i++) {
        media_sub_t *s = &m->subs[i];
        if (s->used && s->alias_known && s->alias == t->alias) {
            sub = i;
            if (s->part) t->part_sub = i;
        }
    }
    if (sub >= 0) {
        keep_newest(m, sub, t);
        return true;
    }
    if (m->in_alias_known && t->alias == m->in_alias) {
        m->in_subgroups++;
        return true;
    }
    if (m->draining && t->alias == m->drain_alias) {
        m->drain_got++;
        return true;
    }
    return m->in_prev_until_us && t->alias == m->in_prev_alias && esp_timer_get_time() < m->in_prev_until_us;
}

/* The ended desk's last signals came, or DRAIN_US passed: the application
 * learns it left, with the state the subscription is in now. */
static void drain_end(moq_client_t *m, const char *why)
{
    if (!m->draining) return;
    m->draining = false;
    m->in_prev_alias = m->drain_alias;
    m->in_prev_until_us = esp_timer_get_time() + PREV_WATCH_US;
    if (m->cb.state) m->cb.state(m->cb.ctx, m->state, why);
}

static void drain_check(moq_client_t *m)
{
    if (!m->draining) return;
    if (esp_timer_get_time() >= m->drain_until_us) {
        ESP_LOGW(TAG, "incoming track: %llu of its %llu streams came in %lld s; the publisher counted gone",
                 (unsigned long long)m->drain_got, (unsigned long long)m->drain_count, (long long)(DRAIN_US / 1000000));
        drain_end(m, "publisher left; its last signals did not come");
        return;
    }
    if (m->drain_got < m->drain_count) return;
    for (int i = 0; i < MAX_TRACKED; i++) {
        const track_t *t = &m->tracks[i];
        if (t->used && t->kind == ST_SUBGROUP && t->header_done && !t->held && t->alias == m->drain_alias &&
            !t->any_object) {
            return;                                    /* counted, its signal not yet read */
        }
    }
    drain_end(m, "publisher left; subscribing again");
}

static size_t parse_subgroup(moq_client_t *m, track_t *t, bool fin);

/* Held subgroups, oldest first (the order the relay opened them): read
 * those whose alias is known now, and those no SUBSCRIBE_OK can name any
 * more as any stream of nobody's. */
static void release_held(moq_client_t *m)
{
    bool first = true;
    uint64_t after = 0;
    for (;;) {
        track_t *t = NULL;
        for (int i = 0; i < MAX_TRACKED; i++) {
            track_t *c = &m->tracks[i];
            if (c->used && c->kind == ST_SUBGROUP && c->held && (first || c->id > after) && (!t || c->id < t->id)) t = c;
        }
        if (!t) return;
        first = false;
        after = t->id;
        if (!subgroup_bind(m, t) && in_waiting(m)) continue;
        t->held = false;
        uint64_t id = t->id;
        size_t used = parse_subgroup(m, t, t->fin);
        if (!t->used || t->id != id) continue;
        memmove(t->buf, t->buf + used, t->len - used);
        t->len -= used;
        if (t->fin) t->used = false;
    }
}

/* Objects on a subgroup stream; returns bytes used. */
static size_t parse_subgroup(moq_client_t *m, track_t *t, bool fin)
{
    size_t pos = 0;
    rd_t r = { t->buf, t->len, 0, false };
    if (!t->header_done) {
        uint64_t kind = rv(&r);
        t->alias = rv(&r);
        t->group = rv(&r);
        int mode = (int)((kind & 0x06) >> 1);
        if (mode == 2) rv(&r);                         /* explicit subgroup id */
        if (!(kind & 0x20)) rb(&r, 1);                 /* priority */
        if (r.bad) return 0;
        t->has_props = kind & 0x01;
        t->header_done = true;
        t->part_sub = -1;
        pos = r.pos;
        if (!subgroup_bind(m, t) && in_waiting(m) && held_count(m) < HELD_MAX) {
            t->held = true;                            /* read once a SUBSCRIBE_OK names its alias */
            return pos;
        }
    }
    if (t->held) return 0;
    while (pos < t->len) {
        if (t->obj_off < t->obj_total) {               /* rest of an object in pieces */
            size_t n = t->len - pos;
            if (n > t->obj_total - t->obj_off) n = (size_t)(t->obj_total - t->obj_off);
            media_sub_t *s = &m->subs[t->part_sub];
            if (s->used && s->part) s->part(s->ctx, t->group, (size_t)t->obj_total, (size_t)t->obj_off, t->buf + pos, n);
            t->obj_off += n;
            pos += n;
            continue;
        }
        rd_t o = { t->buf, t->len, pos, false };
        uint64_t delta = rv(&o);
        if (t->has_props) {
            uint64_t pl = rv(&o);
            rb(&o, pl);
        }
        uint64_t len = rv(&o);
        if (!o.bad && len > 0 && t->part_sub >= 0) {   /* hand the payload over as it comes */
            t->obj_total = len;
            t->obj_off = 0;
            pos = o.pos;
            continue;
        }
        const uint8_t *payload = NULL;
        if (len == 0) rv(&o);                          /* status */
        else payload = rb(&o, len);
        if (o.bad) break;
        uint64_t object = t->any_object ? t->prev_object + delta + 1 : delta;
        t->any_object = true;
        t->prev_object = object;
        bool in = (m->in_alias_known && t->alias == m->in_alias) || (m->draining && t->alias == m->drain_alias);
        if (payload && in && m->cb.signal) {
            m->cb.signal(m->cb.ctx, t->group, payload, (size_t)len);
        } else if (payload && m->in_prev_until_us && t->alias == m->in_prev_alias &&
                   esp_timer_get_time() < m->in_prev_until_us) {
            ESP_LOGW(TAG, "a signal came after its track ended, group %llu: \"%.*s\" (not taken)",
                     (unsigned long long)t->group, (int)(len < 48 ? len : 48), (const char *)payload);
        }
        pos = o.pos;
    }
    (void)fin;
    return pos;
}

static void on_stream_data(moq_client_t *m, uint64_t id, const uint8_t *d, size_t n, bool fin)
{
    track_t *t = track_for(m, id, false, ST_NONE);
    if (!t) {
        if ((id & 3) == 3) {                           /* server unidirectional */
            uint64_t kind;
            int k = moq_vi64_get(d, n, &kind);
            int what = (k && kind == MSG_SETUP) ? ST_PEER_CTRL : (k && kind == FETCH_STREAM) ? ST_FETCH_DATA :
                       (k && (kind & 0x10)) ? ST_SUBGROUP : ST_IGNORE;
            t = track_for(m, id, true, what);
        } else if ((id & 3) == 1) {                    /* server bidirectional: a request */
            t = track_for(m, id, true, ST_PEER_REQ);
        }
        if (!t) {
            /* No slot free: refuse the whole stream now, or its later bytes
             * would be taken for the start of a new one. */
            if ((id & 1) == 1) {
                ESP_LOGW(TAG, "stream %llu: no slot free, refused", (unsigned long long)id);
                qc_stream_cancel(m->qc, id, RESET_CANCELLED);
            }
            return;
        }
    }
    t->seen_us = esp_timer_get_time();
    if (t->kind == ST_IGNORE) {
        if (fin) t->used = false;
        return;
    }
    if (t->kind == ST_FETCH_DATA) {
        /* In chunks: the stream may bring many large objects at once; all
         * but a partial item header is used at each step. */
        while (n > 0) {
            size_t c = BUF_CAP - t->len;
            if (c > n) c = n;
            if (c == 0) {
                fetch_finish(m, false, 0, "fetch item header too long");
                return;
            }
            memcpy(t->buf + t->len, d, c);
            t->len += c;
            d += c;
            n -= c;
            size_t used = parse_fetch(m, t);
            if (!t->used || t->id != id || t->kind != ST_FETCH_DATA) return;
            memmove(t->buf, t->buf + used, t->len - used);
            t->len -= used;
        }
        if (fin) {
            /* the relay closed the data stream: complete if nothing is cut off */
            if (m->fetch.in_object || t->len) fetch_finish(m, false, 0, "fetch data stream ended early");
            else fetch_finish(m, true, 0, "");
        }
        return;
    }
    if (t->len + n > BUF_CAP) {
        ESP_LOGW(TAG, "stream %llu: message too large, dropped", (unsigned long long)id);
        if (t->kind == ST_SUBGROUP) {
            /* an object nobody takes in pieces (no subscription for it any
             * more, or not yet): the rest of the stream is of no use */
            drop_stream(m, id);
            return;
        }
        t->len = 0;
        return;
    }
    memcpy(t->buf + t->len, d, n);
    t->len += n;
    size_t used = t->kind == ST_SUBGROUP ? parse_subgroup(m, t, fin) : parse_messages(m, t);
    /* Released while parsing; its slot may already hold a new request. */
    if (!t->used || t->id != id) return;
    memmove(t->buf, t->buf + used, t->len - used);
    t->len -= used;
    if (fin && t->kind == ST_FETCH_REQ) {
        t->used = false;                               /* FETCH_OK came; data goes on */
        return;
    }
    if (fin && t->held) {
        t->fin = true;                                 /* kept until read or dropped */
        return;
    }
    if (fin) {
        if (t->kind == ST_REQ_IN && (int64_t)t->id == m->in_stream &&
            m->state != MOQ_STATE_FAILED) {
            /* the relay ended our subscription without a message: wait again */
            end_request(m, t);
            set_state(m, MOQ_STATE_READY, "incoming track ended; subscribing again");
            send_subscribe_in(m);
            return;
        }
        if (t->kind == ST_REQ_OUT && (int64_t)t->id == m->out_stream) {
            m->out_ok = false;
            m->out_stream = -1;
        }
        if (t->kind == ST_MEDIA_SUB && m->subs[t->slot].stream == (int64_t)t->id) {
            m->subs[t->slot].alias_known = false;
            m->subs[t->slot].stream = -1;
        }
        if (t->kind == ST_MEDIA_PUB && m->pubs[t->slot].stream == (int64_t)t->id) {
            if (m->pubs[t->slot].state != MOQ_PUB_REFUSED) m->pubs[t->slot].state = MOQ_PUB_ENDED;
            m->pubs[t->slot].stream = -1;
        }
        if (t->kind == ST_REQ_IN || t->kind == ST_REQ_OUT || t->kind == ST_MEDIA_SUB ||
            t->kind == ST_MEDIA_PUB) end_request(m, t);
        else t->used = false;
    }
}

void moq_on_stream_data(moq_client_t *m, uint64_t id, const uint8_t *d, size_t n, bool fin)
{
    on_stream_data(m, id, d, n, fin);
    if (m->release_due) {
        m->release_due = false;
        release_held(m);
    }
    drain_check(m);
}

/* --- public ------------------------------------------------------------ */

moq_client_t *moq_client_new(qc_conn_t *qc, const char *device_name, uint64_t connect_count,
                             const moq_callbacks_t *cb)
{
    return moq_client_new_move(qc, device_name, connect_count, connect_count, false, cb);
}

moq_client_t *moq_client_new_move(qc_conn_t *qc, const char *device_name, uint64_t connect_count,
                                  uint64_t track_tag, bool move, const moq_callbacks_t *cb)
{
    moq_client_t *m = heap_caps_calloc(1, sizeof(*m), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!m) return NULL;
    m->qc = qc;
    m->cb = *cb;
    m->connect_count = connect_count;
    m->move = move;
    m->in_stream = m->out_stream = -1;
    snprintf(m->name, sizeof(m->name), "%s", device_name);
    snprintf(m->out_name, sizeof(m->out_name), "out.%llx", (unsigned long long)track_tag);

    /* namespace: the name's parts split at '/' (daphnis device_namespace) */
    int fields = 1;
    for (const char *p = m->name; *p; p++) fields += *p == '/';
    size_t n = moq_vi64_put(m->ns, fields);
    const char *start = m->name;
    for (const char *p = m->name;; p++) {
        if (*p == '/' || *p == '\0') {
            n += put_prefixed(m->ns + n, start, (size_t)(p - start));
            start = p + 1;
            if (!*p) break;
        }
    }
    m->ns_len = n;
    send_setup(m);
    return m;
}

void moq_client_free(moq_client_t *m)
{
    free(m);
}

int moq_send_signal(moq_client_t *m, const uint8_t *d, size_t len)
{
    if (m->state < MOQ_STATE_READY || m->state == MOQ_STATE_FAILED || len > sizeof(m->pending)) return -1;
    if (m->out_ok) return send_object(m, d, len);
    if (m->has_pending) return -1;                     /* one waits already */
    memcpy(m->pending, d, len);
    m->pending_len = len;
    m->has_pending = true;
    if (m->out_stream < 0) send_publish_out(m);
    return 0;
}

uint64_t moq_out_group(const moq_client_t *m)
{
    return m->out_group;
}

void moq_set_out_group(moq_client_t *m, uint64_t group)
{
    m->out_group = group;
}

moq_state_t moq_state(const moq_client_t *m)
{
    return m->state;
}

bool moq_relay_time(const moq_client_t *m, uint64_t *unix_ms)
{
    if (!m->has_time) return false;
    *unix_ms = m->relay_time_ms;
    return true;
}

/* --- media ------------------------------------------------------------- */

static void media_sub_open(moq_client_t *m, int i)
{
    media_sub_t *s = &m->subs[i];
    int64_t id = send_subscribe(m, s->track, s->relay);
    track_t *t = id >= 0 ? track_for(m, (uint64_t)id, true, ST_MEDIA_SUB) : NULL;
    if (!t) {
        if (slot_log_due(m)) ESP_LOGW(TAG, "media %s: no %s free for the SUBSCRIBE; again in 1 s", s->track,
                                      id < 0 ? "stream" : "slot");
        if (id >= 0) qc_stream_cancel(m->qc, (uint64_t)id, RESET_CANCELLED);
        s->retry_at_us = esp_timer_get_time() + MEDIA_RETRY_US;
        return;
    }
    t->slot = i;
    s->stream = id;
    s->alias_known = false;
    s->asked = true;
}

/* Renews media subscriptions the relay ended; called from moq_media_* and
 * on every datagram, so a renewal waits at most until the next call. A
 * `.relay` track is asked once: refused or ended, it stays so. */
static void media_tick(moq_client_t *m)
{
    if (m->state < MOQ_STATE_READY || m->state == MOQ_STATE_FAILED) return;
    for (int i = 0; i < MOQ_MEDIA_MAX; i++) {
        if (m->subs[i].used && m->subs[i].wanted && m->subs[i].stream < 0 &&
            !(m->subs[i].relay && m->subs[i].asked) &&
            esp_timer_get_time() >= m->subs[i].retry_at_us) {
            media_sub_open(m, i);
        }
    }
}

/* A relay's stream that belongs to nothing any more. */
static bool track_orphan(const moq_client_t *m, const track_t *t)
{
    switch (t->kind) {
    case ST_SUBGROUP:
        if (!t->header_done) return false;             /* DEAD_US decides */
        if (t->held && in_waiting(m)) return false;    /* DEAD_US decides */
        if (m->in_alias_known && t->alias == m->in_alias) return false;
        if (m->draining && t->alias == m->drain_alias) return false;
        for (int i = 0; i < MOQ_MEDIA_MAX; i++) {
            const media_sub_t *s = &m->subs[i];
            if (s->used && s->alias_known && s->alias == t->alias) return false;
        }
        return true;
    case ST_IGNORE:
        return true;
    case ST_MEDIA_SUB:
        return !m->subs[t->slot].used || m->subs[t->slot].stream != (int64_t)t->id;
    case ST_MEDIA_PUB:
        return !m->pubs[t->slot].used || m->pubs[t->slot].stream != (int64_t)t->id;
    case ST_REQ_IN:
        return (int64_t)t->id != m->in_stream;
    case ST_REQ_OUT:
        return (int64_t)t->id != m->out_stream;
    default:
        return false;                                  /* control, the relay's requests, the fetch */
    }
}

/* What is finished closes nicely within GRACE_US or is dropped; what
 * is left over is dropped. One line says what had to be dropped. */
static void clean_up(moq_client_t *m)
{
    int64_t now = esp_timer_get_time();
    int ours = 0, theirs = 0, sub = 0;
    for (int i = 0; i < m->linger_n;) {
        uint64_t id = m->linger[i].id;
        bool open = qc_stream_is_open(m->qc, id);
        if (open && now < m->linger[i].drop_at) { i++; continue; }
        if (open) {
            drop_stream(m, id);
            ours++;
        }
        memmove(m->linger + i, m->linger + i + 1, (size_t)(m->linger_n - i - 1) * sizeof(m->linger[0]));
        m->linger_n--;
    }
    int64_t rx = (int64_t)qc_last_rx_us(m->qc);
    for (int i = 0; i < MAX_TRACKED; i++) {
        track_t *t = &m->tracks[i];
        if (!t->used) continue;
        int64_t quiet = rx - t->seen_us;
        /* Quiet is no sign of death for a subgroup of a live track: signals
         * come 14 s apart, and cancelling one made the relay end the whole
         * incoming track mid-call (chaos `delay`). Such a subgroup goes
         * only once its track is gone (orphan); by time only one whose header
         * never came. */
        bool dead = ((t->kind == ST_SUBGROUP && (!t->header_done || t->held)) || t->kind == ST_IGNORE ||
                     t->kind == ST_PEER_REQ) && quiet >= DEAD_US;
        if (!dead && !(quiet >= GRACE_US && track_orphan(m, t))) continue;
        if (t->kind == ST_SUBGROUP) sub++;
        else theirs++;
        drop_stream(m, t->id);
    }
    if (ours || theirs || sub) {
        ESP_LOGW(TAG, "cleaned up: %d of our streams not closed in %lld s, %d subgroups and %d other streams of the relay left open",
                 ours, (long long)(GRACE_US / 1000000), sub, theirs);
    }
}

void moq_tick(moq_client_t *m)
{
    if (m->in_retry && m->state == MOQ_STATE_READY) send_subscribe_in(m);
    media_tick(m);
    clean_up(m);
    drain_check(m);
}

void moq_slots(const moq_client_t *m, moq_slots_t *out)
{
    memset(out, 0, sizeof(*out));
    out->max = MAX_TRACKED;
    for (int i = 0; i < MAX_TRACKED; i++) {
        const track_t *t = &m->tracks[i];
        if (!t->used) continue;
        out->tracks++;
        switch (t->kind) {
        case ST_PEER_CTRL: out->control++; break;
        case ST_REQ_IN: case ST_REQ_OUT: case ST_PEER_REQ: case ST_FETCH_REQ: out->requests++; break;
        case ST_MEDIA_SUB: case ST_MEDIA_PUB: out->media++; break;
        case ST_SUBGROUP: out->subgroups++; break;
        default: out->other++; break;
        }
    }
    out->closing = m->linger_n;
}

int moq_media_subscribe_parts(moq_client_t *m, const char *track, moq_media_part_fn fn, void *ctx)
{
    int i = moq_media_subscribe(m, track, NULL, ctx);
    if (i >= 0) m->subs[i].part = fn;
    return i;
}

int moq_relay_subscribe(moq_client_t *m, const char *track, moq_media_part_fn fn, void *ctx)
{
    for (int i = 0; i < MOQ_MEDIA_MAX; i++) {
        media_sub_t *s = &m->subs[i];
        if (s->used) continue;
        memset(s, 0, sizeof(*s));
        s->used = s->wanted = s->relay = true;
        snprintf(s->track, sizeof(s->track), "%s", track);
        s->stream = -1;
        s->part = fn;
        s->ctx = ctx;
        media_tick(m);
        return i;
    }
    return -1;
}

bool moq_relay_subscribed(const moq_client_t *m, int sub)
{
    if (sub < 0 || sub >= MOQ_MEDIA_MAX) return false;
    const media_sub_t *s = &m->subs[sub];
    return s->used && s->relay && s->stream >= 0 && s->alias_known;
}

void moq_media_keep_newest(moq_client_t *m, int sub, int n)
{
    if (sub >= 0 && sub < MOQ_MEDIA_MAX && m->subs[sub].used) m->subs[sub].keep = n;
}

uint32_t moq_media_stopped(const moq_client_t *m, int sub)
{
    return sub >= 0 && sub < MOQ_MEDIA_MAX ? m->subs[sub].stopped : 0;
}

/* A subgroup of `sub` began: stop the oldest beyond its limit. The
 * stream ids rise in the order the relay opened them. */
static void keep_newest(moq_client_t *m, int sub, const track_t *begun)
{
    media_sub_t *s = &m->subs[sub];
    if (s->keep <= 0) return;
    for (;;) {
        int open = 0;
        track_t *oldest = NULL;
        for (int i = 0; i < MAX_TRACKED; i++) {
            track_t *t = &m->tracks[i];
            if (!t->used || t->kind != ST_SUBGROUP || !t->header_done || t->alias != s->alias) continue;
            open++;
            if (t != begun && (!oldest || t->id < oldest->id)) oldest = t;
        }
        if (open <= s->keep || !oldest) return;
        s->stopped++;
        drop_stream(m, oldest->id);
    }
}

int moq_media_subscribe(moq_client_t *m, const char *track, moq_media_fn fn, void *ctx)
{
    for (int i = 0; i < MOQ_MEDIA_MAX; i++) {
        media_sub_t *s = &m->subs[i];
        if (s->used) continue;
        memset(s, 0, sizeof(*s));
        s->used = s->wanted = true;
        snprintf(s->track, sizeof(s->track), "%s", track);
        s->stream = -1;
        s->fn = fn;
        s->ctx = ctx;
        media_tick(m);
        return i;
    }
    return -1;
}

void moq_media_unsubscribe(moq_client_t *m, int sub)
{
    if (sub < 0 || sub >= MOQ_MEDIA_MAX || !m->subs[sub].used) return;
    media_sub_t *s = &m->subs[sub];
    if (s->stream >= 0) {
        /* The subscriber cancels with STOP_SENDING (daphnis moqt-leg 4.1);
         * a half-close alone leaves the subscription standing. */
        track_t *t = track_for(m, (uint64_t)s->stream, false, ST_NONE);
        if (t) t->used = false;
        qc_stream_cancel(m->qc, (uint64_t)s->stream, RESET_CANCELLED);
    }
    s->used = s->wanted = false;
}

int moq_media_publish(moq_client_t *m, const char *track, uint64_t alias)
{
    int slot = -1;
    for (int i = 0; i < MOQ_MEDIA_MAX; i++) {
        if (m->pubs[i].used && strcmp(m->pubs[i].track, track) == 0) { slot = i; break; }
    }
    for (int i = 0; slot < 0 && i < MOQ_MEDIA_MAX; i++) {
        if (!m->pubs[i].used) slot = i;
    }
    if (slot < 0) return -1;
    media_pub_t *p = &m->pubs[slot];
    if (p->used && (p->state == MOQ_PUB_WAITING || p->state == MOQ_PUB_LIVE)) return slot;
    memset(p, 0, sizeof(*p));
    p->used = true;
    snprintf(p->track, sizeof(p->track), "%s", track);
    p->alias = alias;
    p->state = MOQ_PUB_WAITING;
    p->stream = send_publish(m, track, alias);
    track_t *t = p->stream >= 0 ? track_for(m, (uint64_t)p->stream, true, ST_MEDIA_PUB) : NULL;
    if (!t) {
        /* said, not swallowed: without it a call's voice went nowhere */
        if (slot_log_due(m)) ESP_LOGW(TAG, "media %s: no %s free for the PUBLISH; tried again", track,
                                      p->stream < 0 ? "stream" : "slot");
        if (p->stream >= 0) qc_stream_cancel(m->qc, (uint64_t)p->stream, RESET_CANCELLED);
        p->stream = -1;
        p->state = MOQ_PUB_REFUSED;
        return slot;
    }
    t->slot = slot;
    media_tick(m);
    return slot;
}

moq_pub_state_t moq_media_state(const moq_client_t *m, int pub)
{
    if (pub < 0 || pub >= MOQ_MEDIA_MAX || !m->pubs[pub].used) return MOQ_PUB_NONE;
    return m->pubs[pub].state;
}

int moq_media_send(moq_client_t *m, int pub, uint64_t group, uint64_t ts48, const uint8_t *data, size_t len)
{
    if (pub < 0 || pub >= MOQ_MEDIA_MAX || m->pubs[pub].state != MOQ_PUB_LIVE) return -1;
    uint8_t dg[QC_MAX_PACKET];
    uint8_t props[12];
    size_t pl = moq_vi64_put(props, MOQ_PROP_TIMESTAMP);
    pl += moq_vi64_put(props + pl, ts48);
    size_t n = moq_vi64_put(dg, DG_PROPERTIES | DG_END_OF_GROUP | DG_ZERO_OBJECT_ID | DG_DEFAULT_PRIO);
    n += moq_vi64_put(dg + n, m->pubs[pub].alias);
    n += moq_vi64_put(dg + n, group);
    n += put_prefixed(dg + n, props, pl);
    if (n + len > sizeof(dg)) return -1;
    memcpy(dg + n, data, len);
    return qc_datagram_send(m->qc, dg, n + len);
}

void moq_media_done(moq_client_t *m, int pub)
{
    if (pub < 0 || pub >= MOQ_MEDIA_MAX || !m->pubs[pub].used) return;
    media_pub_t *p = &m->pubs[pub];
    if (p->stream >= 0) {
        uint8_t body[32], msg[40];
        /* nicely: PUBLISH_DONE, then the relay finishes its side */
        size_t n = 0;
        n += moq_vi64_put(body + n, PUBLISH_DONE_TRACK_ENDED);
        n += moq_vi64_put(body + n, 0);                /* no streams: datagrams only */
        n += put_prefixed(body + n, "call over", 9);
        size_t len = frame(msg, MSG_PUBLISH_DONE, body, n);
        qc_stream_write(m->qc, (uint64_t)p->stream, msg, len, true);
        track_t *t = track_for(m, (uint64_t)p->stream, false, ST_NONE);
        if (t) t->used = false;
        moq_linger(m, p->stream);
    }
    p->used = false;
}

/* ALWAYS | PROPERTIES | END_OF_GROUP | DEFAULT_PRIORITY | FIRST_OBJECT,
 * subgroup ID 0: the whole group on one stream, fin ends it. */
#define SUBGROUP_MEDIA 0x79

int64_t moq_media_group_open(moq_client_t *m, int pub, uint64_t group, uint32_t cap)
{
    if (pub < 0 || pub >= MOQ_MEDIA_MAX || m->pubs[pub].state != MOQ_PUB_LIVE) return -1;
    int64_t id = qc_open_uni_cap(m->qc, cap);
    if (id < 0) return -1;
    uint8_t hdr[24];
    size_t n = moq_vi64_put(hdr, SUBGROUP_MEDIA);
    n += moq_vi64_put(hdr + n, m->pubs[pub].alias);
    n += moq_vi64_put(hdr + n, group);
    qc_stream_write(m->qc, (uint64_t)id, hdr, n, false);
    return id;
}

bool moq_media_group_fits(moq_client_t *m, int64_t stream, size_t len)
{
    return stream >= 0 && qc_stream_room(m->qc, (uint64_t)stream) >= len + 32;
}

int moq_media_group_write(moq_client_t *m, int64_t stream, uint64_t ts48, const uint8_t *data, size_t len)
{
    if (!moq_media_group_fits(m, stream, len)) return -1;
    uint8_t hdr[32], props[12];
    size_t pl = moq_vi64_put(props, MOQ_PROP_TIMESTAMP);
    pl += moq_vi64_put(props + pl, ts48);
    size_t n = moq_vi64_put(hdr, 0);                    /* object ID delta: the next one */
    n += put_prefixed(hdr + n, props, pl);
    n += moq_vi64_put(hdr + n, len);
    qc_stream_write(m->qc, (uint64_t)stream, hdr, n, false);
    return qc_stream_write(m->qc, (uint64_t)stream, data, len, false) == len ? 0 : -1;
}

void moq_media_group_close(moq_client_t *m, int64_t stream)
{
    if (stream >= 0) qc_stream_write(m->qc, (uint64_t)stream, NULL, 0, true);
}

void moq_on_datagram(moq_client_t *m, const uint8_t *d, size_t len)
{
    media_tick(m);
    rd_t r = { d, len, 0, false };
    uint64_t kind = rv(&r);
    if (r.bad || !((kind <= 0x0F) || (kind >= 0x20 && kind <= 0x2F))) return;
    uint64_t alias = rv(&r);
    uint64_t group = rv(&r);
    if (!(kind & DG_ZERO_OBJECT_ID)) rv(&r);
    if (!(kind & DG_DEFAULT_PRIO)) rb(&r, 1);
    uint64_t ts = 0;
    bool has_ts = false;
    if (kind & DG_PROPERTIES) {
        uint64_t pl = rv(&r);
        const uint8_t *p = rb(&r, pl);
        if (!p) return;
        rd_t pr = { p, pl, 0, false };
        uint64_t key = 0;
        while (pr.pos < pr.len && !pr.bad) {
            key += rv(&pr);                            /* delta-coded types */
            if (key & 1) {
                uint64_t vl = rv(&pr);
                rb(&pr, vl);
            } else {
                uint64_t v = rv(&pr);
                if (key == MOQ_PROP_TIMESTAMP && !pr.bad) { ts = v; has_ts = true; }
            }
        }
    }
    if (r.bad || (kind & DG_STATUS)) return;
    for (int i = 0; i < MOQ_MEDIA_MAX; i++) {
        media_sub_t *s = &m->subs[i];
        if (s->used && s->alias_known && s->alias == alias && s->fn) {
            s->fn(s->ctx, group, ts, has_ts, d + r.pos, len - r.pos);
            return;
        }
    }
}

/* --- fetch ------------------------------------------------------------- */

/* "fw/p4-eth" as a namespace tuple; returns its length, 0 if too long. */
static size_t ns_encode(const char *ns, uint8_t *out, size_t cap)
{
    int fields = 1;
    for (const char *p = ns; *p; p++) fields += *p == '/';
    if (strlen(ns) + 2 * (size_t)fields + 2 > cap) return 0;
    size_t n = moq_vi64_put(out, fields);
    const char *start = ns;
    for (const char *p = ns;; p++) {
        if (*p == '/' || *p == '\0') {
            n += put_prefixed(out + n, start, (size_t)(p - start));
            start = p + 1;
            if (!*p) break;
        }
    }
    return n;
}

int moq_fetch(moq_client_t *m, const char *ns, const char *track,
              uint64_t start_group, uint64_t start_object, uint64_t end_group, uint64_t end_object,
              moq_fetch_piece_fn piece, moq_fetch_done_fn done, void *ctx)
{
    if (m->fetch.active || m->state < MOQ_STATE_READY || m->state == MOQ_STATE_FAILED) return -1;
    uint8_t body[200], msg[220];
    size_t n = 0;
    uint64_t req = m->next_request;
    n += moq_vi64_put(body + n, req);
    n += moq_vi64_put(body + n, FETCH_STANDALONE);
    size_t nl = ns_encode(ns, body + n, 120);
    if (!nl || strlen(track) > 40) return -1;
    n += nl;
    n += put_prefixed(body + n, track, strlen(track));
    n += moq_vi64_put(body + n, start_group);
    n += moq_vi64_put(body + n, start_object);
    n += moq_vi64_put(body + n, end_group);
    n += moq_vi64_put(body + n, end_object);
    n += moq_vi64_put(body + n, 0);                    /* no parameters: ascending */
    int64_t id = qc_open_bidi(m->qc);
    if (id < 0) return -1;
    track_t *t = track_for(m, (uint64_t)id, true, ST_FETCH_REQ);
    if (!t) return -1;
    m->next_request += 2;
    size_t len = frame(msg, MSG_FETCH, body, n);
    qc_stream_write(m->qc, (uint64_t)id, msg, len, false);
    memset(&m->fetch, 0, sizeof(m->fetch));
    fetch_t *f = &m->fetch;
    f->active = true;
    f->request_id = req;
    f->req_stream = id;
    f->data_stream = -1;
    f->piece = piece;
    f->done = done;
    f->ctx = ctx;
    return 0;
}

void moq_fetch_cancel(moq_client_t *m)
{
    fetch_t *f = &m->fetch;
    if (!f->active) return;
    f->active = false;
    for (int i = 0; i < MAX_TRACKED; i++) {
        track_t *t = &m->tracks[i];
        if (t->used && (t->kind == ST_FETCH_REQ || t->kind == ST_FETCH_DATA)) {
            qc_stream_cancel(m->qc, t->id, RESET_CANCELLED);
            t->used = false;
        }
    }
    if (f->req_stream >= 0) qc_stream_cancel(m->qc, (uint64_t)f->req_stream, RESET_CANCELLED);
    if (f->data_stream >= 0) qc_stream_cancel(m->qc, (uint64_t)f->data_stream, RESET_CANCELLED);
}

bool moq_fetch_running(const moq_client_t *m)
{
    return m->fetch.active;
}
