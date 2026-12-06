/*
 * QUIC v1 client connection. See qc.h for scope.
 *
 * Packet numbers are always sent with 4 bytes, so header protection always
 * finds its sample. Loss recovery follows RFC 9002 in a reduced form:
 * packet and time thresholds, PTO with exponential backoff, a fixed window
 * instead of congestion control (the device sends little).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_timer.h"
#include "dc_aes.h"
#include "dc_sha256.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "qc.h"


static const char *TAG = "qc";

#define SP_INITIAL   0
#define SP_HANDSHAKE 1
#define SP_APP       2
#define NSPACES      3

#define CID_LEN          8
#define MAX_SENT         256
#define MAX_RANGES       16
/* Stream slots: the peer may have PEER_BIDI + PEER_UNI streams open
 * at once, and those slots are kept for it; ours get the rest. With 16 for
 * all while the peer was allowed 32, a burst of late streams filled the
 * table and the session ended (found by the chaos tests). */
#define MAX_STREAMS      48
#define PEER_BIDI        4
#define PEER_UNI         24
#define OWN_MAX          (MAX_STREAMS - PEER_BIDI - PEER_UNI)
#define PEER_GAPS        32  /* peer streams not seen yet below the highest seen */
#define STOPPED_MAX      32  /* peer streams we stopped, until their final size is known */
#define CRYPTO_RX_CAP    8192
#define CRYPTO_TX_CAP    8192
#define STREAM_RX_CAP    65536
#define STREAM_TX_CAP    16384
#define DGRAM_QUEUE      8
#define WINDOW_BYTES     (64 * 1024)     /* bytes in flight at most */

#define CONN_WINDOW      (1024 * 1024)
#define STREAM_WINDOW    STREAM_RX_CAP

#define ERR_NO_ERROR          0x00
#define ERR_INTERNAL          0x01
#define ERR_FLOW_CONTROL      0x03
#define ERR_STREAM_STATE      0x05
#define ERR_FRAME_ENCODING    0x07
#define ERR_TRANSPORT_PARAM   0x08
#define ERR_PROTOCOL          0x0a
#define ERR_CRYPTO_BASE       0x100

static const uint8_t V1_SALT[20] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

/* --- small types ------------------------------------------------------- */

typedef struct {
    dc_aes128_gcm_t aead;
    dc_aes128_ecb_t hp;
    uint8_t iv[12];
    bool ok;
} keys_t;

typedef struct {
    uint64_t off;
    uint64_t len;
} range_t;

/* Receive side of a byte stream: in-order delivery from out-of-order parts. */
typedef struct {
    uint64_t base;            /* next offset to deliver */
    uint8_t *buf;             /* window [base, base+cap) */
    uint8_t *have;            /* one bit per byte in the window */
    uint32_t cap;
    uint64_t fin_at;
    uint64_t hi;              /* the highest offset received + 1 */
    bool fin_known;
    bool fin_delivered;
} rx_t;

/* Send side: bytes kept until acknowledged. */
typedef struct {
    uint8_t *buf;
    uint32_t cap;
    uint64_t base;            /* offset of buf[head]: everything below is acked */
    uint32_t head;            /* where `base` sits in buf; compacted lazily */
    uint64_t end;             /* offset after the last byte written */
    uint64_t next;            /* first offset never sent */
    range_t resend[16];
    int nresend;
    range_t acked[16];        /* acknowledged ranges above base */
    int nacked;
    bool fin;                 /* the end is at `end` */
    bool fin_sent;
    bool fin_acked;
    bool fin_resend;
} tx_t;

enum { IT_CRYPTO = 1, IT_STREAM, IT_MAX_DATA, IT_MAX_STREAM_DATA, IT_MAX_STREAMS, IT_CTRL };

/* RESET_STREAM and STOP_SENDING for streams we cancelled: kept until
 * acknowledged, sent again if lost. */
#define MAX_CTRL 32      /* stream cancels and refusals waiting to be sent (8 overflowed) */
typedef struct {
    bool used, pending;
    uint8_t type;             /* 0x04 RESET_STREAM or 0x05 STOP_SENDING */
    uint64_t id, code, final;
} ctrl_t;

typedef struct {
    uint8_t kind;
    bool fin;
    uint64_t id;
    uint64_t off;
    uint32_t len;
} item_t;

typedef struct {
    bool used;
    uint8_t space;
    bool ack_eliciting;
    uint16_t size;
    uint64_t pn;
    uint64_t time_us;
    uint8_t nitems;
    item_t items[8];
} sent_t;

#define MAX_ITEMS 8

typedef struct {
    uint64_t lo, hi;          /* inclusive */
} pnr_t;

typedef struct {
    uint64_t next_pn;
    pnr_t rx[MAX_RANGES];     /* received packet numbers, highest first */
    int nrx;
    uint64_t largest_rx_time;
    bool ack_pending;
    bool ping_pending;
    bool discarded;
    bool any_acked;
    uint64_t largest_acked;
    uint64_t loss_time;
    uint64_t last_eliciting_sent;
} space_t;

typedef struct {
    bool used;
    uint64_t id;
    rx_t rx;
    tx_t tx;
    uint64_t peer_max;        /* we may send up to this offset */
    uint64_t rx_limit;        /* the peer may send up to this offset */
    bool max_pending;
    bool low;                 /* sent after all others, oldest first (qc_stream_set_low) */
} stream_t;

struct qc_conn {
    qc_config_t cfg;
    tls13_client_t *tls;
    uint8_t tp[96];
    size_t tp_len;

    uint8_t dcid[20];
    uint8_t dcid_len;
    uint8_t odcid[CID_LEN];
    uint8_t scid[CID_LEN];
    bool got_server_cid;
    uint8_t server_scid[20];
    uint8_t server_scid_len;

    keys_t rx[NSPACES], tx[NSPACES];
    uint8_t app_rx_secret[32], app_tx_secret[32];
    keys_t rx_next;                       /* for a key update by the peer */
    uint8_t next_rx_secret[32], next_tx_secret[32];
    int key_phase;

    space_t sp[NSPACES];
    tx_t crypto_tx[NSPACES];
    rx_t crypto_rx[NSPACES];
    sent_t sent[MAX_SENT];
    uint32_t bytes_in_flight;

    uint32_t srtt, rttvar, min_rtt, latest_rtt;
    bool rtt_init;
    uint32_t pto_count;
    uint32_t peer_max_ack_delay_us;

    uint64_t peer_max_data, data_sent;
    uint64_t rx_data, rx_limit;
    bool max_data_pending;
    uint64_t peer_streams_bidi, peer_streams_uni;   /* how many we may open */
    uint64_t opened_bidi, opened_uni;
    uint64_t peer_sd_bidi_local, peer_sd_bidi_remote, peer_sd_uni;
    stream_t streams[MAX_STREAMS];
    /* how many streams of each type the peer may open (we raise it as they close) */
    uint64_t adv_streams_bidi, adv_streams_uni;
    /* the peer's streams we have closed, per type (0 bidi, 1 uni): every
     * index below `base`, and those marked in `mask` above it. A late copy
     * of their data must not open them again. */
    /* The peer's streams, per type (0 bidi, 1 uni): opened in order, so one
     * at or below the highest seen is closed unless it is in the table or
     * still a gap, a lower one whose first frame has not come. */
    bool peer_any[2];
    uint64_t peer_max_idx[2];
    uint64_t peer_gap[2][PEER_GAPS];
    int peer_gaps[2];
    bool max_streams_bidi_pending, max_streams_uni_pending;
    /* The peer's streams we stopped before their end: what of each
     * is counted in rx_data so far. The peer counts every byte it sent up to
     * the final size against the connection's window, so we must count them
     * too, or our window closes for good (2.7.25's chaos: after three calls
     * of stopped pictures the relay could send nothing on any stream). */
    struct { uint64_t id, counted; } stopped[STOPPED_MAX];
    int stopped_n;
    ctrl_t ctrl[MAX_CTRL];

    uint8_t dgq[DGRAM_QUEUE][QC_MAX_PACKET];
    uint16_t dglen[DGRAM_QUEUE];
    int dg_head, dg_count;
    uint64_t peer_max_dgram;

    bool tls_done;
    bool confirmed;
    bool closed;
    bool close_pending;
    uint64_t close_error;
    char close_reason[64];
    bool closed_by_peer;
    bool close_app;              /* the peer closed with an application error (0x1d) */

    uint64_t idle_timeout_us;
    uint64_t last_rx_us, last_tx_us;
    bool path_response_pending;
    uint8_t path_data[8];
    qc_stats_t stats;
};

/* --- varints and byte helpers ----------------------------------------- */

static size_t vlen(uint64_t v)
{
    return v < 64 ? 1 : v < 16384 ? 2 : v < (1u << 30) ? 4 : 8;
}

static size_t put_v(uint8_t *p, uint64_t v)
{
    size_t n = vlen(v);
    uint8_t tag = n == 1 ? 0x00 : n == 2 ? 0x40 : n == 4 ? 0x80 : 0xC0;
    for (size_t i = 0; i < n; i++) {
        p[n - 1 - i] = (uint8_t)(v >> (8 * i));
    }
    p[0] |= tag;
    return n;
}

typedef struct {
    const uint8_t *p;
    size_t len, pos;
    bool bad;
} rd_t;

static uint64_t get_v(rd_t *r)
{
    if (r->pos >= r->len) { r->bad = true; return 0; }
    size_t n = (size_t)1 << (r->p[r->pos] >> 6);
    if (n > r->len - r->pos) { r->bad = true; return 0; }
    uint64_t v = r->p[r->pos] & 0x3F;
    for (size_t i = 1; i < n; i++) v = (v << 8) | r->p[r->pos + i];
    r->pos += n;
    return v;
}

/* `n` as read from the wire (up to 2^62): compared with what is left, not
 * added to pos, so it cannot wrap, also with the P4's 32-bit size_t. */
static const uint8_t *get_b(rd_t *r, uint64_t n)
{
    if (r->bad || r->pos > r->len || n > r->len - r->pos) { r->bad = true; return NULL; }
    const uint8_t *p = r->p + r->pos;
    r->pos += n;
    return p;
}

/* --- keys -------------------------------------------------------------- */

static void keys_free(keys_t *k)
{
    if (k->ok) {
        dc_aes128_gcm_free(&k->aead);
        dc_aes128_ecb_free(&k->hp);
    }
    memset(k, 0, sizeof(*k));
}

static void keys_set(keys_t *k, const uint8_t secret[32])
{
    uint8_t key[16], hp[16];
    keys_free(k);
    dc_hkdf_expand_label(secret, "quic key", NULL, 0, key, 16);
    dc_hkdf_expand_label(secret, "quic iv", NULL, 0, k->iv, 12);
    dc_hkdf_expand_label(secret, "quic hp", NULL, 0, hp, 16);
    dc_aes128_gcm_init(&k->aead, key);
    dc_aes128_ecb_init(&k->hp, hp);
    k->ok = true;
    memset(key, 0, sizeof(key));
    memset(hp, 0, sizeof(hp));
}

static void nonce_for(const keys_t *k, uint64_t pn, uint8_t nonce[12])
{
    memcpy(nonce, k->iv, 12);
    for (int i = 0; i < 8; i++) {
        nonce[11 - i] ^= (uint8_t)(pn >> (8 * i));
    }
}

/* --- receive buffers --------------------------------------------------- */

static bool rx_init(rx_t *r, uint32_t cap)
{
    memset(r, 0, sizeof(*r));
    r->buf = heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    r->have = heap_caps_calloc(1, cap / 8, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    r->cap = cap;
    return r->buf && r->have;
}

static void rx_free(rx_t *r)
{
    free(r->buf);
    free(r->have);
    memset(r, 0, sizeof(*r));
}

/* Store [off, off+len). Returns false if it lies beyond the window. */
static bool rx_insert(rx_t *r, uint64_t off, const uint8_t *d, size_t len, bool fin)
{
    if (fin) {
        r->fin_known = true;
        r->fin_at = off + len;
    }
    uint64_t end = off + len;
    if (end > r->hi) r->hi = end;
    if (end <= r->base) {
        return true;                               /* old data */
    }
    if (end > r->base + r->cap) {
        return false;
    }
    if (off < r->base) {
        d += r->base - off;
        off = r->base;
    }
    for (uint64_t o = off; o < end; o++) {
        uint32_t i = (uint32_t)((o) % r->cap);
        r->buf[i] = d[o - off];
        r->have[i / 8] |= (uint8_t)(1 << (i % 8));
    }
    return true;
}

/* Take the contiguous bytes at base (up to `max`), into `out`. */
static size_t rx_take(rx_t *r, uint8_t *out, size_t max)
{
    size_t n = 0;
    while (n < max) {
        uint32_t i = (uint32_t)(r->base % r->cap);
        if (!(r->have[i / 8] & (1 << (i % 8)))) {
            break;
        }
        out[n++] = r->buf[i];
        r->have[i / 8] &= (uint8_t)~(1 << (i % 8));
        r->base++;
    }
    return n;
}

/* --- send buffers ------------------------------------------------------ */

static bool tx_init(tx_t *t, uint32_t cap)
{
    memset(t, 0, sizeof(*t));
    t->buf = heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    t->cap = cap;
    return t->buf != NULL;
}

static void tx_free(tx_t *t)
{
    free(t->buf);
    memset(t, 0, sizeof(*t));
}

static size_t tx_write(tx_t *t, const uint8_t *d, size_t len)
{
    size_t used = (size_t)(t->end - t->base);
    size_t room = t->cap - used;
    if (len > room) {
        len = room;
    }
    /* Acknowledgements only move `head`; move the data down once, when the
     * write would not fit behind it (per-ACK moves of large media
     * buffers starved the CPU). */
    if (t->head + used + len > t->cap) {
        memmove(t->buf, t->buf + t->head, used);
        t->head = 0;
    }
    memcpy(t->buf + t->head + used, d, len);
    t->end += len;
    return len;
}

/* Adds [off, off+len) to a list of 16 ranges, merged with one it overlaps
 * or touches. Returns false if the list is full and nothing touches. */
static bool add_range(range_t *list, int *n, uint64_t off, uint64_t len)
{
    for (int i = 0; i < *n; i++) {
        range_t *r = &list[i];
        if (off <= r->off + r->len && off + len >= r->off) {     /* overlap or touch */
            uint64_t lo = off < r->off ? off : r->off;
            uint64_t hi = (off + len) > (r->off + r->len) ? off + len : r->off + r->len;
            r->off = lo;
            r->len = hi - lo;
            return true;
        }
    }
    if (*n < 16) {
        list[(*n)++] = (range_t){ off, len };
        return true;
    }
    return false;
}

/* Bytes to send again: never dropped. With the list full, the nearest range
 * grows to cover them too; sending some bytes twice is harmless. */
static void add_resend(tx_t *t, uint64_t off, uint64_t len)
{
    if (add_range(t->resend, &t->nresend, off, len)) return;
    int best = 0;
    uint64_t best_gap = UINT64_MAX;
    for (int i = 0; i < t->nresend; i++) {
        range_t *r = &t->resend[i];
        uint64_t gap = off > r->off + r->len ? off - (r->off + r->len) : r->off > off + len ? r->off - (off + len) : 0;
        if (gap < best_gap) { best_gap = gap; best = i; }
    }
    range_t *r = &t->resend[best];
    uint64_t lo = off < r->off ? off : r->off;
    uint64_t hi = off + len > r->off + r->len ? off + len : r->off + r->len;
    r->off = lo;
    r->len = hi - lo;
}

static void tx_ack(tx_t *t, uint64_t off, uint64_t len, bool fin)
{
    if (fin) {
        t->fin_acked = true;
    }
    if (len == 0 || off + len <= t->base) {
        return;
    }
    /* No room to remember it: send those bytes again instead, so they are
     * acknowledged once more later; forgetting them would hold `base` back
     * for good and stall the stream. */
    if (!add_range(t->acked, &t->nacked, off, len)) add_resend(t, off, len);
    /* advance base over acknowledged bytes at the front */
    bool moved = true;
    while (moved) {
        moved = false;
        for (int i = 0; i < t->nacked; i++) {
            range_t *r = &t->acked[i];
            if (r->off <= t->base && r->off + r->len > t->base) {
                uint64_t nb = r->off + r->len;
                t->head += (uint32_t)(nb - t->base);
                t->base = nb;
                if (t->base == t->end) t->head = 0;   /* empty: start over */
                t->acked[i] = t->acked[--t->nacked];
                moved = true;
                break;
            }
            if (r->off + r->len <= t->base) {
                t->acked[i] = t->acked[--t->nacked];
                moved = true;
                break;
            }
        }
    }
}

static void tx_lost(tx_t *t, uint64_t off, uint64_t len, bool fin)
{
    if (fin && !t->fin_acked) {
        t->fin_resend = true;
    }
    if (len && off + len > t->base) {
        if (off < t->base) {
            len -= t->base - off;
            off = t->base;
        }
        add_resend(t, off, len);
    }
}

static bool tx_has_data(const tx_t *t)
{
    return t->buf && (t->nresend || t->next < t->end || (t->fin && !t->fin_sent) || t->fin_resend);
}

/* --- streams ----------------------------------------------------------- */

static void queue_ctrl(qc_conn_t *c, uint8_t type, uint64_t id, uint64_t code, uint64_t final);

static stream_t *find_stream(qc_conn_t *c, uint64_t id)
{
    for (int i = 0; i < MAX_STREAMS; i++) {
        if (c->streams[i].used && c->streams[i].id == id) {
            return &c->streams[i];
        }
    }
    return NULL;
}

static stream_t *new_stream(qc_conn_t *c, uint64_t id)
{
    for (int i = 0; i < MAX_STREAMS; i++) {
        stream_t *s = &c->streams[i];
        if (!s->used) {
            memset(s, 0, sizeof(*s));
            bool uni = id & 2, ours = (id & 1) == 0;
            if (!uni || !ours) {
                if (!rx_init(&s->rx, STREAM_RX_CAP)) return NULL;
            }
            if (!uni || ours) {
                if (!tx_init(&s->tx, STREAM_TX_CAP)) { rx_free(&s->rx); return NULL; }
            }
            s->used = true;
            s->id = id;
            s->rx_limit = STREAM_WINDOW;
            s->peer_max = uni ? c->peer_sd_uni : ours ? c->peer_sd_bidi_remote : c->peer_sd_bidi_local;
            return s;
        }
    }
    return NULL;
}

static void free_stream(stream_t *s)
{
    rx_free(&s->rx);
    tx_free(&s->tx);
    s->used = false;
}

/* A frame for the peer's stream `id` (odd) that is not in the table: is it
 * a new stream (true), or one that is over (false)? Records it as seen.
 * Gaps past PEER_GAPS are forgotten, the oldest first: such a stream counts
 * as over, which only costs a stream that was very late. The old way kept
 * a 64-stream window from the oldest open stream; the relay's control
 * stream stays open for the session, so after 64 streams a late or doubled
 * frame of a closed stream opened it again, for good (chaos tests). */
static bool peer_stream_new(qc_conn_t *c, uint64_t id)
{
    int t = (id & 2) ? 1 : 0;
    uint64_t idx = id >> 2;
    if (!c->peer_any[t] || idx > c->peer_max_idx[t]) {
        uint64_t from = c->peer_any[t] ? c->peer_max_idx[t] + 1 : 0;
        if (idx - from > PEER_GAPS) from = idx - PEER_GAPS;   /* a jump: only the nearest gaps */
        for (uint64_t g = from; g < idx; g++) {
            if (c->peer_gaps[t] == PEER_GAPS) {
                memmove(c->peer_gap[t], c->peer_gap[t] + 1, (PEER_GAPS - 1) * sizeof(uint64_t));
                c->peer_gaps[t]--;
            }
            c->peer_gap[t][c->peer_gaps[t]++] = g;
        }
        c->peer_any[t] = true;
        c->peer_max_idx[t] = idx;
        return true;
    }
    for (int i = 0; i < c->peer_gaps[t]; i++) {
        if (c->peer_gap[t][i] == idx) {
            memmove(c->peer_gap[t] + i, c->peer_gap[t] + i + 1, (size_t)(c->peer_gaps[t] - i - 1) * sizeof(uint64_t));
            c->peer_gaps[t]--;
            return true;
        }
    }
    return false;
}

static void conn_window(qc_conn_t *c);

/* A peer's stream we stop: from now its bytes are counted here, up to its
 * final size, as they arrive. The oldest record goes when full. */
static void stopped_add(qc_conn_t *c, uint64_t id, uint64_t counted)
{
    if (c->stopped_n == STOPPED_MAX) {
        memmove(c->stopped, c->stopped + 1, (STOPPED_MAX - 1) * sizeof(c->stopped[0]));
        c->stopped_n--;
    }
    c->stopped[c->stopped_n].id = id;
    c->stopped[c->stopped_n].counted = counted;
    c->stopped_n++;
}

/* Bytes of a stopped stream up to `upto` (an offset seen, or its final
 * size): count what was not counted yet. Returns whether it was stopped. */
static bool stopped_count(qc_conn_t *c, uint64_t id, uint64_t upto, bool final)
{
    for (int i = 0; i < c->stopped_n; i++) {
        if (c->stopped[i].id != id) continue;
        if (upto > c->stopped[i].counted) {
            c->rx_data += upto - c->stopped[i].counted;
            c->stopped[i].counted = upto;
            conn_window(c);
        }
        if (final) {
            memmove(c->stopped + i, c->stopped + i + 1, (size_t)(c->stopped_n - i - 1) * sizeof(c->stopped[0]));
            c->stopped_n--;
        }
        return true;
    }
    return false;
}

/* Free a stream once both directions are finished; for a stream the peer
 * opened, let it open one more of that type (MAX_STREAMS). */
static void maybe_free_stream(qc_conn_t *c, stream_t *s)
{
    bool rx_done = !s->rx.buf || s->rx.fin_delivered;
    bool tx_done = !s->tx.buf || (s->tx.fin && s->tx.fin_acked && s->tx.base == s->tx.end);
    if (!s->used || !rx_done || !tx_done) return;
    if (s->id & 1) {
        if (s->id & 2) {
            c->adv_streams_uni++;
            c->max_streams_uni_pending = true;
        } else {
            c->adv_streams_bidi++;
            c->max_streams_bidi_pending = true;
        }
    }
    free_stream(s);
}

/* --- closing ----------------------------------------------------------- */

static void conn_close(qc_conn_t *c, uint64_t error, const char *reason, bool by_peer)
{
    if (c->closed) {
        return;
    }
    c->closed = true;
    c->close_error = error;
    snprintf(c->close_reason, sizeof(c->close_reason), "%s", reason ? reason : "");
    c->close_pending = !by_peer;
    c->closed_by_peer = by_peer;
    ESP_LOGI(TAG, "closed by %s: 0x%llx %s", by_peer ? "peer" : "us",
             (unsigned long long)error, c->close_reason);
    if (c->cfg.cb.closed) {
        c->cfg.cb.closed(c->cfg.cb.ctx, error, by_peer, c->close_reason);
    }
}

/* --- transport parameters --------------------------------------------- */

static size_t tp_put(uint8_t *p, uint64_t id, uint64_t v)
{
    size_t n = put_v(p, id);
    n += put_v(p + n, vlen(v));
    n += put_v(p + n, v);
    return n;
}

static void make_transport_params(qc_conn_t *c)
{
    uint8_t *p = c->tp;
    size_t n = 0;
    n += tp_put(p + n, 0x01, c->cfg.idle_timeout_ms);          /* max_idle_timeout */
    n += tp_put(p + n, 0x03, c->cfg.max_packet);               /* max_udp_payload_size: the peer sends no larger */
    n += tp_put(p + n, 0x04, CONN_WINDOW);                     /* initial_max_data */
    n += tp_put(p + n, 0x05, STREAM_WINDOW);                   /* ..._bidi_local */
    n += tp_put(p + n, 0x06, STREAM_WINDOW);                   /* ..._bidi_remote */
    n += tp_put(p + n, 0x07, STREAM_WINDOW);                   /* ..._uni */
    n += tp_put(p + n, 0x08, PEER_BIDI);                       /* initial_max_streams_bidi */
    n += tp_put(p + n, 0x09, PEER_UNI);                        /* initial_max_streams_uni */
    n += tp_put(p + n, 0x0e, 2);                               /* active_connection_id_limit */
    n += tp_put(p + n, 0x20, QC_MAX_PACKET);                   /* max_datagram_frame_size */
    n += put_v(p + n, 0x0f);                                   /* initial_source_connection_id */
    n += put_v(p + n, CID_LEN);
    memcpy(p + n, c->scid, CID_LEN);
    n += CID_LEN;
    c->tp_len = n;
}

static int read_peer_params(qc_conn_t *c)
{
    size_t len;
    const uint8_t *tp = tls13_client_peer_params(c->tls, &len);
    rd_t r = { tp, len, 0, false };
    bool odcid_ok = false, iscid_ok = false;
    c->peer_max_ack_delay_us = 25000;
    while (r.pos < r.len && !r.bad) {
        uint64_t id = get_v(&r);
        uint64_t l = get_v(&r);
        const uint8_t *v = get_b(&r, l);
        if (r.bad) break;
        rd_t vr = { v, l, 0, false };
        switch (id) {
        case 0x00: odcid_ok = l == CID_LEN && memcmp(v, c->odcid, CID_LEN) == 0; break;
        case 0x0f: iscid_ok = l == c->server_scid_len && memcmp(v, c->server_scid, l) == 0; break;
        case 0x01: {
            uint64_t ms = get_v(&vr);
            if (ms && ms * 1000 < c->idle_timeout_us) c->idle_timeout_us = ms * 1000;
            break;
        }
        case 0x04: c->peer_max_data = get_v(&vr); break;
        case 0x05: c->peer_sd_bidi_local = get_v(&vr); break;
        case 0x06: c->peer_sd_bidi_remote = get_v(&vr); break;
        case 0x07: c->peer_sd_uni = get_v(&vr); break;
        case 0x08: c->peer_streams_bidi = get_v(&vr); break;
        case 0x09: c->peer_streams_uni = get_v(&vr); break;
        case 0x0b: c->peer_max_ack_delay_us = (uint32_t)get_v(&vr) * 1000; break;
        case 0x20: c->peer_max_dgram = get_v(&vr); break;
        default: break;
        }
    }
    if (r.bad || !odcid_ok || !iscid_ok) {
        conn_close(c, ERR_TRANSPORT_PARAM, "server transport parameters", false);
        return -1;
    }
    return 0;
}

/* --- TLS glue ---------------------------------------------------------- */

static int level_space(tls13_level_t lv)
{
    return lv == TLS13_LEVEL_INITIAL ? SP_INITIAL : lv == TLS13_LEVEL_HANDSHAKE ? SP_HANDSHAKE : SP_APP;
}

static void on_tls_secret(void *ctx, tls13_level_t level, bool write, const uint8_t secret[32])
{
    qc_conn_t *c = ctx;
    int s = level_space(level);
    keys_set(write ? &c->tx[s] : &c->rx[s], secret);
    if (s == SP_APP) {
        memcpy(write ? c->app_tx_secret : c->app_rx_secret, secret, 32);
    }
}

static void on_tls_ticket(void *ctx, const tls13_ticket_t *t)
{
    qc_conn_t *c = ctx;
    if (c->cfg.cb.ticket) {
        c->cfg.cb.ticket(c->cfg.cb.ctx, t);
    }
}

static void pull_tls_output(qc_conn_t *c)
{
    static const tls13_level_t levels[] = { TLS13_LEVEL_INITIAL, TLS13_LEVEL_HANDSHAKE, TLS13_LEVEL_APP };
    for (int i = 0; i < 3; i++) {
        const uint8_t *d;
        size_t n = tls13_client_output(c->tls, levels[i], &d);
        if (n) {
            size_t took = tx_write(&c->crypto_tx[i], d, n);
            tls13_client_sent(c->tls, levels[i], took);
        }
    }
}

static void crypto_received(qc_conn_t *c, int s)
{
    static const tls13_level_t levels[] = { TLS13_LEVEL_INITIAL, TLS13_LEVEL_HANDSHAKE, TLS13_LEVEL_APP };
    uint8_t buf[512];
    size_t n;
    while ((n = rx_take(&c->crypto_rx[s], buf, sizeof(buf))) > 0) {
        int alert = tls13_client_input(c->tls, levels[s], buf, n);
        if (alert) {
            conn_close(c, ERR_CRYPTO_BASE + alert, tls13_client_error(c->tls), false);
            return;
        }
    }
    pull_tls_output(c);
    if (!c->tls_done && tls13_client_done(c->tls)) {
        c->tls_done = true;
        if (read_peer_params(c) == 0) {
            ESP_LOGI(TAG, "handshake complete%s, server %s",
                     tls13_client_resumed(c->tls) ? " (resumed)" : "",
                     *tls13_client_peer_cn(c->tls) ? tls13_client_peer_cn(c->tls) : "(from ticket)");
        }
    }
}

/* --- ACKs, RTT and loss ------------------------------------------------ */

static void record_pn(space_t *sp, uint64_t pn, uint64_t now)
{
    /* keep ranges sorted from highest; merge neighbours */
    int i = 0;
    while (i < sp->nrx && sp->rx[i].lo > pn + 1) i++;
    if (i < sp->nrx && pn + 1 >= sp->rx[i].lo && pn <= sp->rx[i].hi + 1) {
        if (pn < sp->rx[i].lo) sp->rx[i].lo = pn;
        if (pn > sp->rx[i].hi) sp->rx[i].hi = pn;
        if (i + 1 < sp->nrx && sp->rx[i + 1].hi + 1 >= sp->rx[i].lo) {     /* join */
            sp->rx[i].lo = sp->rx[i + 1].lo;
            memmove(&sp->rx[i + 1], &sp->rx[i + 2], (sp->nrx - i - 2) * sizeof(pnr_t));
            sp->nrx--;
        }
    } else {
        if (sp->nrx == MAX_RANGES) sp->nrx--;                     /* forget the oldest */
        memmove(&sp->rx[i + 1], &sp->rx[i], (sp->nrx - i) * sizeof(pnr_t));
        sp->rx[i] = (pnr_t){ pn, pn };
        sp->nrx++;
    }
    if (sp->rx[0].hi == pn) sp->largest_rx_time = now;
}

static bool seen_pn(const space_t *sp, uint64_t pn)
{
    for (int i = 0; i < sp->nrx; i++) {
        if (pn >= sp->rx[i].lo && pn <= sp->rx[i].hi) return true;
    }
    return false;
}

static tx_t *item_tx(qc_conn_t *c, const item_t *it)
{
    if (it->kind == IT_CRYPTO) return &c->crypto_tx[it->id];
    if (it->kind == IT_STREAM) {
        stream_t *s = find_stream(c, it->id);
        return s ? &s->tx : NULL;
    }
    return NULL;
}

static void on_packet_acked(qc_conn_t *c, sent_t *p)
{
    for (int i = 0; i < p->nitems; i++) {
        tx_t *t = item_tx(c, &p->items[i]);
        if (t && t->buf) {
            tx_ack(t, p->items[i].off, p->items[i].len, p->items[i].fin);
            if (p->items[i].kind == IT_STREAM) {
                stream_t *s = find_stream(c, p->items[i].id);
                if (s) maybe_free_stream(c, s);
            }
        } else if (p->items[i].kind == IT_CTRL && p->items[i].id < MAX_CTRL) {
            c->ctrl[p->items[i].id].used = false;
        }
    }
    if (p->ack_eliciting) c->bytes_in_flight -= p->size < c->bytes_in_flight ? p->size : c->bytes_in_flight;
    p->used = false;
}

static void on_packet_lost(qc_conn_t *c, sent_t *p)
{
    for (int i = 0; i < p->nitems; i++) {
        item_t *it = &p->items[i];
        tx_t *t = item_tx(c, it);
        if (t && t->buf) {
            tx_lost(t, it->off, it->len, it->fin);
        } else if (it->kind == IT_MAX_DATA) {
            c->max_data_pending = true;
        } else if (it->kind == IT_MAX_STREAM_DATA) {
            stream_t *s = find_stream(c, it->id);
            if (s) s->max_pending = true;
        } else if (it->kind == IT_MAX_STREAMS) {
            if (it->id) c->max_streams_uni_pending = true;
            else c->max_streams_bidi_pending = true;
        } else if (it->kind == IT_CTRL && it->id < MAX_CTRL && c->ctrl[it->id].used) {
            c->ctrl[it->id].pending = true;
        }
    }
    if (p->ack_eliciting) c->bytes_in_flight -= p->size < c->bytes_in_flight ? p->size : c->bytes_in_flight;
    c->stats.packets_lost++;
    p->used = false;
}

static void update_rtt(qc_conn_t *c, uint64_t sample, uint64_t ack_delay)
{
    c->latest_rtt = (uint32_t)sample;
    if (!c->rtt_init) {
        c->rtt_init = true;
        c->min_rtt = c->srtt = c->latest_rtt;
        c->rttvar = c->latest_rtt / 2;
        return;
    }
    if (c->latest_rtt < c->min_rtt) c->min_rtt = c->latest_rtt;
    uint64_t adj = c->latest_rtt;
    if (adj >= c->min_rtt + ack_delay) adj -= ack_delay;
    uint32_t d = (uint32_t)(c->srtt > adj ? c->srtt - adj : adj - c->srtt);
    c->rttvar = (3 * c->rttvar + d) / 4;
    c->srtt = (uint32_t)((7 * (uint64_t)c->srtt + adj) / 8);
}

static uint64_t loss_delay(const qc_conn_t *c)
{
    uint64_t base = c->rtt_init ? (c->srtt > c->latest_rtt ? c->srtt : c->latest_rtt) : 333000;
    uint64_t d = base * 9 / 8;
    return d < 1000 ? 1000 : d;
}

static void detect_lost(qc_conn_t *c, int s, uint64_t now)
{
    space_t *sp = &c->sp[s];
    sp->loss_time = 0;
    if (!sp->any_acked) return;
    uint64_t delay = loss_delay(c);
    for (int i = 0; i < MAX_SENT; i++) {
        sent_t *p = &c->sent[i];
        if (!p->used || p->space != s || p->pn > sp->largest_acked) continue;
        if (sp->largest_acked >= p->pn + 3 || p->time_us + delay <= now) {
            on_packet_lost(c, p);
        } else {
            uint64_t t = p->time_us + delay;
            if (!sp->loss_time || t < sp->loss_time) sp->loss_time = t;
        }
    }
}

static void on_ack_frame(qc_conn_t *c, int s, rd_t *r, bool ecn, uint64_t now)
{
    uint64_t largest = get_v(r);
    uint64_t delay = get_v(r);
    uint64_t count = get_v(r);
    uint64_t first = get_v(r);
    if (r->bad || first > largest) { r->bad = true; return; }
    space_t *sp = &c->sp[s];
    uint64_t hi = largest, lo = largest - first;
    bool newly_largest = false;
    for (uint64_t k = 0;; k++) {
        for (int i = 0; i < MAX_SENT; i++) {
            sent_t *p = &c->sent[i];
            if (p->used && p->space == s && p->pn >= lo && p->pn <= hi) {
                if (p->pn == largest && p->ack_eliciting) {
                    uint64_t ack_delay = (delay << 3);                /* exponent 3 */
                    if (s == SP_APP && ack_delay > c->peer_max_ack_delay_us) ack_delay = c->peer_max_ack_delay_us;
                    if (s != SP_APP) ack_delay = 0;
                    update_rtt(c, now - p->time_us, ack_delay);
                    newly_largest = true;
                }
                on_packet_acked(c, p);
            }
        }
        if (k == count) break;
        uint64_t gap = get_v(r), len = get_v(r);
        if (r->bad || lo < gap + 2) { r->bad = true; return; }
        hi = lo - gap - 2;
        if (len > hi) { r->bad = true; return; }
        lo = hi - len;
    }
    if (ecn) { get_v(r); get_v(r); get_v(r); }
    if (!sp->any_acked || largest > sp->largest_acked) {
        sp->largest_acked = largest;
        sp->any_acked = true;
    }
    (void)newly_largest;
    c->pto_count = 0;
    detect_lost(c, s, now);
}

/* --- frames ------------------------------------------------------------ */

/* The application may cancel the stream from its callback (MoQT does when
 * it has no slot), which frees it, and may open another in the same slot:
 * after each callback, stop if the slot is no longer this stream
 * (found by the chaos tests, a panic in rx_take). Returns whether it is. */
/* Open the connection's window again when half is used. */
static void conn_window(qc_conn_t *c)
{
    if (c->rx_data + CONN_WINDOW / 2 > c->rx_limit) {
        c->rx_limit = c->rx_data + CONN_WINDOW;
        c->max_data_pending = true;
    }
}

static bool deliver_stream(qc_conn_t *c, stream_t *s)
{
    uint8_t buf[1024];
    size_t n;
    const uint64_t id = s->id;
    while ((n = rx_take(&s->rx, buf, sizeof(buf))) > 0) {
        c->rx_data += n;
        bool fin = s->rx.fin_known && s->rx.base == s->rx.fin_at;
        if (fin) s->rx.fin_delivered = true;
        if (c->cfg.cb.stream_data) c->cfg.cb.stream_data(c->cfg.cb.ctx, id, buf, n, fin);
        if (!s->used || s->id != id || c->closed) { conn_window(c); return false; }
    }
    if (s->rx.fin_known && !s->rx.fin_delivered && s->rx.base == s->rx.fin_at) {
        s->rx.fin_delivered = true;
        if (c->cfg.cb.stream_data) c->cfg.cb.stream_data(c->cfg.cb.ctx, id, NULL, 0, true);
        if (!s->used || s->id != id || c->closed) { conn_window(c); return false; }
    }
    /* open the windows again when half is used */
    if (s->rx.base + STREAM_WINDOW / 2 > s->rx_limit) {
        s->rx_limit = s->rx.base + STREAM_WINDOW;
        s->max_pending = true;
    }
    conn_window(c);
    return true;
}

static int process_frames(qc_conn_t *c, int s, const uint8_t *payload, size_t len,
                          bool *eliciting, uint64_t now)
{
    rd_t r = { payload, len, 0, false };
    while (r.pos < r.len && !r.bad && !c->closed) {
        uint64_t type = get_v(&r);
        if (type != 0x00 && type != 0x02 && type != 0x03 && type != 0x1c && type != 0x1d) {
            *eliciting = true;
        }
        if (s != SP_APP && !(type <= 0x03 || type == 0x06 || type == 0x1c)) {
            conn_close(c, ERR_PROTOCOL, "frame not allowed here", false);
            return -1;
        }
        switch (type) {
        case 0x00: break;                                           /* PADDING */
        case 0x01: break;                                           /* PING */
        case 0x02:
        case 0x03: on_ack_frame(c, s, &r, type == 0x03, now); break;
        case 0x04: {                                                /* RESET_STREAM */
            uint64_t id = get_v(&r); get_v(&r); uint64_t fsz = get_v(&r);
            stream_t *st = find_stream(c, id);
            if (!st && (id & 1) && stopped_count(c, id, fsz, true)) break;   /* one we stopped: its final size */
            if (!st && (id & 1) && peer_stream_new(c, id)) {
                /* its bytes count against the window too */
                c->rx_data += fsz;
                conn_window(c);
                /* reset before any of its data came: over at once, its
                 * credit given back, later frames ignored */
                if (id & 2) { c->adv_streams_uni++; c->max_streams_uni_pending = true; }
                else { c->adv_streams_bidi++; c->max_streams_bidi_pending = true; }
            }
            if (st && st->rx.buf && !st->rx.fin_delivered) {
                st->rx.fin_known = true;
                st->rx.fin_at = st->rx.base;
                /* the bytes up to the final size count as received (RFC 9000 4.5) */
                if (fsz > st->rx.base) c->rx_data += fsz - st->rx.base;
                if (deliver_stream(c, st)) maybe_free_stream(c, st);
            }
            break;
        }
        case 0x05: {                                                /* STOP_SENDING */
            uint64_t id = get_v(&r); get_v(&r);
            stream_t *st = find_stream(c, id);
            if (st && st->tx.buf) {                                 /* drop what is left */
                st->tx.end = st->tx.next;
                st->tx.nresend = 0;
            }
            break;
        }
        case 0x06: {                                                /* CRYPTO */
            uint64_t off = get_v(&r), l = get_v(&r);
            const uint8_t *d = get_b(&r, l);
            if (r.bad) break;
            if (!rx_insert(&c->crypto_rx[s], off, d, l, false)) {
                conn_close(c, ERR_CRYPTO_BASE + 80, "crypto buffer exceeded", false);
                return -1;
            }
            crypto_received(c, s);
            break;
        }
        case 0x07: { uint64_t l = get_v(&r); get_b(&r, l); break; } /* NEW_TOKEN */
        case 0x10: { uint64_t v = get_v(&r); if (v > c->peer_max_data) c->peer_max_data = v; break; }
        case 0x11: {                                                /* MAX_STREAM_DATA */
            uint64_t id = get_v(&r), v = get_v(&r);
            stream_t *st = find_stream(c, id);
            if (st && v > st->peer_max) st->peer_max = v;
            break;
        }
        case 0x12: { uint64_t v = get_v(&r); if (v > c->peer_streams_bidi) c->peer_streams_bidi = v; break; }
        case 0x13: { uint64_t v = get_v(&r); if (v > c->peer_streams_uni) c->peer_streams_uni = v; break; }
        case 0x14: get_v(&r); break;                                /* DATA_BLOCKED */
        case 0x15: get_v(&r); get_v(&r); break;                     /* STREAM_DATA_BLOCKED */
        case 0x16: case 0x17: get_v(&r); break;                     /* STREAMS_BLOCKED */
        case 0x18: {                                                /* NEW_CONNECTION_ID: kept as is */
            get_v(&r); get_v(&r);
            const uint8_t *l = get_b(&r, 1);
            if (l) get_b(&r, *l + 16);
            break;
        }
        case 0x19: get_v(&r); break;                                /* RETIRE_CONNECTION_ID */
        case 0x1a: {                                                /* PATH_CHALLENGE */
            const uint8_t *d = get_b(&r, 8);
            if (d) {
                memcpy(c->path_data, d, 8);
                c->path_response_pending = true;
                c->stats.path_challenges++;
            }
            break;
        }
        case 0x1b: get_b(&r, 8); break;                             /* PATH_RESPONSE */
        case 0x1c:
        case 0x1d: {                                                /* CONNECTION_CLOSE */
            uint64_t err = get_v(&r);
            if (type == 0x1c) get_v(&r);
            uint64_t l = get_v(&r);
            const uint8_t *d = get_b(&r, l);
            char reason[64] = "";
            if (d) snprintf(reason, sizeof(reason), "%.*s", (int)(l < 63 ? l : 63), d);
            if (!c->closed) c->close_app = type == 0x1d;
            conn_close(c, err, reason, true);
            return 0;
        }
        case 0x1e:                                                  /* HANDSHAKE_DONE */
            if (!c->confirmed) {
                c->confirmed = true;
                keys_free(&c->rx[SP_HANDSHAKE]);
                keys_free(&c->tx[SP_HANDSHAKE]);
                c->sp[SP_HANDSHAKE].discarded = true;
                for (int i = 0; i < MAX_SENT; i++) {
                    if (c->sent[i].used && c->sent[i].space == SP_HANDSHAKE) {
                        if (c->sent[i].ack_eliciting) c->bytes_in_flight -= c->sent[i].size < c->bytes_in_flight ? c->sent[i].size : c->bytes_in_flight;
                        c->sent[i].used = false;
                    }
                }
                if (c->cfg.cb.connected) c->cfg.cb.connected(c->cfg.cb.ctx);
            }
            break;
        case 0x30:
        case 0x31: {                                                /* DATAGRAM */
            uint64_t l = type == 0x31 ? get_v(&r) : r.len - r.pos;
            const uint8_t *d = get_b(&r, l);
            if (d) {
                c->stats.datagrams_received++;
                if (c->cfg.cb.datagram) c->cfg.cb.datagram(c->cfg.cb.ctx, d, l);
            }
            break;
        }
        default:
            if (type >= 0x08 && type <= 0x0f) {                     /* STREAM */
                uint64_t id = get_v(&r);
                uint64_t off = (type & 0x04) ? get_v(&r) : 0;
                uint64_t l = (type & 0x02) ? get_v(&r) : r.len - r.pos;
                const uint8_t *d = get_b(&r, l);
                if (r.bad) break;
                stream_t *st = find_stream(c, id);
                if (!st) {
                    if ((id & 1) == 0) break;                       /* ours, already closed */
                    if (stopped_count(c, id, off + l, false)) break;   /* one we stopped: counted only */
                    if (!peer_stream_new(c, id)) break;             /* a late copy: done with it */
                    st = new_stream(c, id);
                    if (!st) {
                        /* No slot or no memory: refuse this stream, not the
                         * session. Its credit comes back as for a
                         * stream that ended. */
                        ESP_LOGW(TAG, "stream %llu refused: no slot free", (unsigned long long)id);
                        queue_ctrl(c, 0x05, id, 0, 0);          /* STOP_SENDING, once: it counts as over now */
                        stopped_add(c, id, 0);
                        stopped_count(c, id, off + l, false);
                        if (id & 2) { c->adv_streams_uni++; c->max_streams_uni_pending = true; }
                        else { c->adv_streams_bidi++; c->max_streams_bidi_pending = true; }
                        break;
                    }
                }
                if (!st->rx.buf) {
                    conn_close(c, ERR_STREAM_STATE, "data on a send-only stream", false);
                    return -1;
                }
                if (off + l > st->rx_limit) {
                    conn_close(c, ERR_FLOW_CONTROL, "stream flow control", false);
                    return -1;
                }
                rx_insert(&st->rx, off, d, l, type & 0x01);
                if (deliver_stream(c, st)) maybe_free_stream(c, st);
                if (c->closed) return -1;
                break;
            }
            conn_close(c, ERR_FRAME_ENCODING, "unknown frame", false);
            return -1;
        }
    }
    if (r.bad) {
        conn_close(c, ERR_FRAME_ENCODING, "bad frame", false);
        return -1;
    }
    return 0;
}

/* --- receiving packets ------------------------------------------------- */

static uint64_t decode_pn(uint64_t largest, bool any, uint64_t truncated, int bits)
{
    uint64_t expected = any ? largest + 1 : 0;
    uint64_t win = (uint64_t)1 << bits, half = win / 2, mask = win - 1;
    uint64_t candidate = (expected & ~mask) | truncated;
    if (candidate + half <= expected && candidate < ((uint64_t)1 << 62) - win) return candidate + win;
    if (candidate > expected + half && candidate >= win) return candidate - win;
    return candidate;
}

/* Remove header protection and decrypt one packet. Returns the payload
 * length (plaintext in place after the header) or -1. */
static int open_packet(qc_conn_t *c, int s, uint8_t *pkt, size_t pn_off, size_t end,
                       uint64_t *pn_out, bool *phase_flip)
{
    keys_t *k = &c->rx[s];
    if (!k->ok || pn_off + 4 + 16 > end) return -1;
    uint8_t mask[16];
    dc_aes128_ecb_encrypt(&k->hp, pkt + pn_off + 4, mask);
    bool longh = pkt[0] & 0x80;
    uint8_t first = pkt[0] ^ (mask[0] & (longh ? 0x0F : 0x1F));
    int pn_len = (first & 3) + 1;
    uint64_t trunc = 0;
    for (int i = 0; i < pn_len; i++) {
        pkt[pn_off + i] ^= mask[1 + i];
        trunc = (trunc << 8) | pkt[pn_off + i];
    }
    pkt[0] = first;
    space_t *sp = &c->sp[s];
    uint64_t pn = decode_pn(sp->nrx ? sp->rx[0].hi : 0, sp->nrx > 0, trunc, pn_len * 8);
    size_t hdr = pn_off + pn_len;
    if (end < hdr + 16) return -1;

    keys_t *use = k;
    *phase_flip = false;
    if (!longh && ((first >> 2) & 1) != c->key_phase) {
        /* The peer started a key update (RFC 9001 6). The new secrets are
         * committed only if this packet decrypts with them. */
        dc_hkdf_expand_label(c->app_rx_secret, "quic ku", NULL, 0, c->next_rx_secret, 32);
        dc_hkdf_expand_label(c->app_tx_secret, "quic ku", NULL, 0, c->next_tx_secret, 32);
        keys_set(&c->rx_next, c->next_rx_secret);
        /* header protection keys do not change */
        dc_aes128_ecb_free(&c->rx_next.hp);
        memcpy(&c->rx_next.hp, &k->hp, sizeof(k->hp));
        use = &c->rx_next;
        *phase_flip = true;
    }
    uint8_t nonce[12];
    nonce_for(use, pn, nonce);
    size_t clen = end - hdr - 16;
    /* One buffer for all packets instead of an allocation per packet (pass
     * 3); packets are opened one at a time, on the session's task. */
    static uint8_t plain[2048];
    if (clen > sizeof(plain)) return -1;
    int ok = dc_aes128_gcm_open(&use->aead, nonce, pkt, hdr, pkt + hdr, clen, pkt + end - 16, plain);
    if (ok == 0) memcpy(pkt + hdr, plain, clen);
    if (ok != 0) return -1;
    *pn_out = pn;
    return (int)clen;
}

static void finish_key_update(qc_conn_t *c)
{
    /* the update was authentic: move both directions to the next phase */
    memcpy(c->app_rx_secret, c->next_rx_secret, 32);
    memcpy(c->app_tx_secret, c->next_tx_secret, 32);
    dc_aes128_ecb_t hp_rx = c->rx[SP_APP].hp, hp_tx = c->tx[SP_APP].hp;
    dc_aes128_gcm_free(&c->rx[SP_APP].aead);
    dc_aes128_gcm_free(&c->tx[SP_APP].aead);
    c->rx[SP_APP] = c->rx_next;
    c->rx[SP_APP].hp = hp_rx;
    memset(&c->rx_next, 0, sizeof(c->rx_next));
    keys_t t = { 0 };
    keys_set(&t, c->app_tx_secret);
    dc_aes128_ecb_free(&t.hp);
    t.hp = hp_tx;
    c->tx[SP_APP] = t;
    c->key_phase ^= 1;
    ESP_LOGI(TAG, "key update to phase %d", c->key_phase);
}


void qc_recv(qc_conn_t *c, const uint8_t *data, size_t len, uint64_t now)
{
    if (c->closed) return;
    static uint8_t buf[2048];
    if (len > sizeof(buf)) return;
    memcpy(buf, data, len);
    size_t pos = 0;
    while (pos < len && !c->closed) {
        uint8_t *pkt = buf + pos;
        size_t avail = len - pos;
        int s;
        size_t pn_off, end;
        if (pkt[0] & 0x80) {
            rd_t r = { pkt, avail, 1, false };
            const uint8_t *ver = get_b(&r, 4);
            if (!ver) return;
            if (!(ver[0] | ver[1] | ver[2] | ver[3])) return;      /* version negotiation */
            const uint8_t *dl = get_b(&r, 1);
            const uint8_t *dcid = dl ? get_b(&r, *dl) : NULL;
            const uint8_t *sl = get_b(&r, 1);
            const uint8_t *scid = sl ? get_b(&r, *sl) : NULL;
            if (r.bad || *dl != CID_LEN || memcmp(dcid, c->scid, CID_LEN) != 0) return;
            int type = (pkt[0] >> 4) & 3;
            if (type == 3) { ESP_LOGW(TAG, "Retry not supported"); return; }
            if (type == 1) return;                                  /* 0-RTT: not for clients */
            if (type == 0) { uint64_t tl = get_v(&r); get_b(&r, tl); }
            uint64_t plen = get_v(&r);
            if (r.bad || r.pos + plen > avail) return;
            s = type == 0 ? SP_INITIAL : SP_HANDSHAKE;
            pn_off = r.pos;
            end = r.pos + plen;
            if (s == SP_INITIAL && !c->got_server_cid && *sl <= 20) {
                c->got_server_cid = true;
                memcpy(c->dcid, scid, *sl);
                c->dcid_len = *sl;
                memcpy(c->server_scid, scid, *sl);
                c->server_scid_len = *sl;
            }
        } else {
            if (avail < 1 + CID_LEN || memcmp(pkt + 1, c->scid, CID_LEN) != 0) return;
            s = SP_APP;
            pn_off = 1 + CID_LEN;
            end = avail;
        }
        pos += end;
        if (c->sp[s].discarded || !c->rx[s].ok) {
            c->stats.packets_dropped++;
            continue;
        }
        uint64_t pn;
        bool flip;
        int plen = open_packet(c, s, pkt, pn_off, end, &pn, &flip);
        if (plen < 0) {
            if (flip) keys_free(&c->rx_next);
            c->stats.packets_dropped++;
            continue;
        }
        if (flip) finish_key_update(c);
        if (seen_pn(&c->sp[s], pn)) {
            c->stats.packets_dropped++;
            continue;
        }
        c->stats.packets_received++;
        c->last_rx_us = now;
        int pn_len = (pkt[0] & 3) + 1;
        bool eliciting = false;
        if (process_frames(c, s, pkt + pn_off + pn_len, (size_t)plen, &eliciting, now) != 0) return;
        record_pn(&c->sp[s], pn, now);
        if (eliciting) c->sp[s].ack_pending = true;
    }
}

/* --- sending packets --------------------------------------------------- */

typedef struct {
    uint8_t *p;
    size_t len, cap;
    sent_t *rec;
    bool elicit;              /* a frame other than ACK, PADDING or CLOSE */
} pb_t;

static bool pb_room(const pb_t *b, size_t n) { return b->len + n <= b->cap; }
static bool items_full(const pb_t *b) { return b->rec->nitems >= MAX_ITEMS; }

static void add_item(pb_t *b, uint8_t kind, uint64_t id, uint64_t off, uint32_t len, bool fin)
{
    b->rec->items[b->rec->nitems++] = (item_t){ kind, fin, id, off, len };
    b->elicit = true;
}

static void put_ack(qc_conn_t *c, int s, pb_t *b, uint64_t now)
{
    space_t *sp = &c->sp[s];
    if (!sp->ack_pending || !sp->nrx) return;
    uint8_t tmp[16 + MAX_RANGES * 16];
    size_t n = 0;
    uint64_t delay = s == SP_APP ? (now - sp->largest_rx_time) >> 3 : 0;
    n += put_v(tmp + n, 0x02);
    n += put_v(tmp + n, sp->rx[0].hi);
    n += put_v(tmp + n, delay);
    n += put_v(tmp + n, sp->nrx - 1);
    n += put_v(tmp + n, sp->rx[0].hi - sp->rx[0].lo);
    for (int i = 1; i < sp->nrx; i++) {
        n += put_v(tmp + n, sp->rx[i - 1].lo - sp->rx[i].hi - 2);
        n += put_v(tmp + n, sp->rx[i].hi - sp->rx[i].lo);
    }
    if (!pb_room(b, n)) return;
    memcpy(b->p + b->len, tmp, n);
    b->len += n;
    sp->ack_pending = false;
}

/* One CRYPTO or STREAM frame from a send buffer: resend first, then new data. */
static bool put_data(qc_conn_t *c, pb_t *b, tx_t *t, bool crypto, uint64_t id, uint64_t limit)
{
    if (!tx_has_data(t) || items_full(b)) return false;
    uint64_t off, len;
    bool resend = t->nresend > 0;
    if (resend) {
        off = t->resend[0].off;
        len = t->resend[0].len;
        if (off < t->base) { uint64_t d = t->base - off; off += d; len = len > d ? len - d : 0; }
    } else {
        off = t->next;
        len = t->end - t->next;
        if (!crypto && off + len > limit) len = limit > off ? limit - off : 0;
    }
    bool fin_only = !crypto && len == 0 && t->fin &&
                    ((!t->fin_sent && t->next == t->end) || t->fin_resend);
    if (len == 0 && !fin_only) {
        if (resend) { t->resend[0] = t->resend[--t->nresend]; }
        return false;
    }
    size_t hdr = crypto ? 1 + vlen(off) + 2 : 1 + vlen(id) + vlen(off) + 2;
    if (!pb_room(b, hdr + (len ? 1 : 0))) return false;
    size_t room = b->cap - b->len - hdr;
    if (len > room) len = room;
    bool fin = !crypto && t->fin && off + len == t->end;
    uint8_t *p = b->p + b->len;
    size_t n = 0;
    if (crypto) {
        n += put_v(p + n, 0x06);
    } else {
        n += put_v(p + n, 0x08 | 0x04 | 0x02 | (fin ? 0x01 : 0));
        n += put_v(p + n, id);
    }
    n += put_v(p + n, off);
    p[n++] = 0x40 | (uint8_t)(len >> 8);                          /* 2-byte length */
    p[n++] = (uint8_t)len;
    memcpy(p + n, t->buf + t->head + (off - t->base), (size_t)len);
    n += len;
    b->len += n;
    add_item(b, crypto ? IT_CRYPTO : IT_STREAM, id, off, (uint32_t)len, fin);
    if (resend) {
        t->resend[0].off += len;
        t->resend[0].len -= len;
        if (t->resend[0].len == 0) t->resend[0] = t->resend[--t->nresend];
    } else {
        t->next += len;
        if (!crypto) c->data_sent += len;
    }
    if (fin) { t->fin_sent = true; t->fin_resend = false; }
    return true;
}

static int sent_free_slot(const qc_conn_t *c);

static size_t build_packet(qc_conn_t *c, int s, uint8_t *out, size_t cap, uint64_t now, bool pad)
{
    space_t *sp = &c->sp[s];
    keys_t *k = &c->tx[s];
    if (!k->ok || sp->discarded) return 0;
    bool longh = s != SP_APP;
    size_t h = 0;
    uint8_t hdr[64];
    if (longh) {
        hdr[h++] = 0xC0 | ((s == SP_INITIAL ? 0 : 2) << 4) | 0x03;
        hdr[h++] = 0; hdr[h++] = 0; hdr[h++] = 0; hdr[h++] = 1;
        hdr[h++] = c->dcid_len;
        memcpy(hdr + h, c->dcid, c->dcid_len); h += c->dcid_len;
        hdr[h++] = CID_LEN;
        memcpy(hdr + h, c->scid, CID_LEN); h += CID_LEN;
        if (s == SP_INITIAL) hdr[h++] = 0;                          /* no token */
        h += 2;                                                     /* length, filled below */
    } else {
        hdr[h++] = 0x40 | (c->key_phase << 2) | 0x03;
        memcpy(hdr + h, c->dcid, c->dcid_len); h += c->dcid_len;
    }
    size_t pn_off = h;
    h += 4;
    if (cap < h + 16 + 8) return 0;

    static uint8_t payload[QC_MAX_PACKET];
    sent_t rec = { 0 };
    pb_t b = { payload, 0, cap - h - 16, &rec, false };
    if (b.cap > sizeof(payload)) b.cap = sizeof(payload);

    put_ack(c, s, &b, now);
    /* A full table of packets in flight counts as a full window:
     * only an ACK or a CONNECTION_CLOSE goes until an acknowledgement or the
     * probe timer frees a place. Marking the oldest as lost instead freed
     * window and queued its data again, so qc_send never ran dry and the
     * driver never got back to reading the acknowledgements. */
    int slot = sent_free_slot(c);
    if (c->close_pending) {
        uint8_t *p = b.p + b.len;
        size_t n = 0, rl = strlen(c->close_reason);
        bool app_err = false;
        n += put_v(p + n, app_err ? 0x1d : 0x1c);
        n += put_v(p + n, c->close_error);
        n += put_v(p + n, 0);
        n += put_v(p + n, rl);
        memcpy(p + n, c->close_reason, rl);
        b.len += n + rl;
        c->close_pending = false;
    } else if (slot >= 0) {
        if (s == SP_APP && c->path_response_pending && pb_room(&b, 9)) {
            b.p[b.len++] = 0x1b;
            memcpy(b.p + b.len, c->path_data, 8);
            b.len += 8;
            b.elicit = true;
            c->path_response_pending = false;
        }
        while (put_data(c, &b, &c->crypto_tx[s], true, (uint64_t)s, UINT64_MAX)) {}
        if (s == SP_APP && c->tls_done) {
            for (int uni = 0; uni < 2; uni++) {
                bool *pending = uni ? &c->max_streams_uni_pending : &c->max_streams_bidi_pending;
                if (*pending && pb_room(&b, 9) && !items_full(&b)) {
                    b.len += put_v(b.p + b.len, uni ? 0x13 : 0x12);
                    b.len += put_v(b.p + b.len, uni ? c->adv_streams_uni : c->adv_streams_bidi);
                    add_item(&b, IT_MAX_STREAMS, (uint64_t)uni, 0, 0, false);
                    *pending = false;
                }
            }
            for (int i = 0; i < MAX_CTRL; i++) {
                ctrl_t *k = &c->ctrl[i];
                if (k->used && k->pending && pb_room(&b, 28) && !items_full(&b)) {
                    b.len += put_v(b.p + b.len, k->type);
                    b.len += put_v(b.p + b.len, k->id);
                    b.len += put_v(b.p + b.len, k->code);
                    if (k->type == 0x04) b.len += put_v(b.p + b.len, k->final);
                    add_item(&b, IT_CTRL, (uint64_t)i, 0, 0, false);
                    b.elicit = true;
                    k->pending = false;
                }
            }
            if (c->max_data_pending && pb_room(&b, 9) && !items_full(&b)) {
                b.len += put_v(b.p + b.len, 0x10);
                b.len += put_v(b.p + b.len, c->rx_limit);
                add_item(&b, IT_MAX_DATA, 0, 0, 0, false);
                c->max_data_pending = false;
            }
            for (int i = 0; i < MAX_STREAMS; i++) {
                stream_t *st = &c->streams[i];
                if (st->used && st->max_pending && pb_room(&b, 17) && !items_full(&b)) {
                    b.len += put_v(b.p + b.len, 0x11);
                    b.len += put_v(b.p + b.len, st->id);
                    b.len += put_v(b.p + b.len, st->rx_limit);
                    add_item(&b, IT_MAX_STREAM_DATA, st->id, 0, 0, false);
                    st->max_pending = false;
                }
            }
            /* Voice first: datagrams are small and late voice is lost voice. */
            while (c->dg_count && pb_room(&b, 1 + 2 + c->dglen[c->dg_head])) {
                uint16_t l = c->dglen[c->dg_head];
                b.p[b.len++] = 0x31;
                b.p[b.len++] = 0x40 | (uint8_t)(l >> 8);
                b.p[b.len++] = (uint8_t)l;
                memcpy(b.p + b.len, c->dgq[c->dg_head], l);
                b.len += l;
                c->dg_head = (c->dg_head + 1) % DGRAM_QUEUE;
                c->dg_count--;
                c->stats.datagrams_sent++;
                b.elicit = true;
            }
            if (c->bytes_in_flight < WINDOW_BYTES) {
                /* Control, requests and signals first, then the low streams
                 * (video) oldest first, so a group's header never waits
                 * behind newer groups. */
                for (int pass = 0; pass < 2; pass++) {
                    uint64_t after = 0;            /* streams by ascending ID, each once */
                    bool any = false;
                    for (;;) {
                        stream_t *st = NULL;
                        for (int i = 0; i < MAX_STREAMS; i++) {
                            stream_t *x = &c->streams[i];
                            if (!x->used || !x->tx.buf || x->low != (pass == 1)) continue;
                            if (any && x->id < after) continue;
                            if (!st || x->id < st->id) st = x;
                        }
                        if (st) { after = st->id + 1; any = true; }
                        if (!st) break;
                        uint64_t conn_room = c->peer_max_data > c->data_sent ? c->peer_max_data - c->data_sent : 0;
                        uint64_t limit = st->peer_max < st->tx.next + conn_room ? st->peer_max : st->tx.next + conn_room;
                        while (put_data(c, &b, &st->tx, false, st->id, limit)) {}
                    }
                }
            }
        }
        if (sp->ping_pending) {
            if (!b.elicit && pb_room(&b, 1)) {
                b.p[b.len++] = 0x01;
                b.elicit = true;
            }
            if (b.elicit) sp->ping_pending = false;
        }
    }
    if (b.len == 0) return 0;
    rec.ack_eliciting = b.elicit;
    if (pad) {                                                      /* client Initial: >= 1200 bytes */
        size_t total = h + b.len + 16;
        if (total < QC_INITIAL_SIZE) {
            size_t add = QC_INITIAL_SIZE - total;
            if (b.len + add > b.cap) add = b.cap - b.len;
            memset(b.p + b.len, 0, add);
            b.len += add;
        }
    }

    uint64_t pn = sp->next_pn++;
    if (longh) {
        uint64_t plen = 4 + b.len + 16;
        hdr[pn_off - 2] = 0x40 | (uint8_t)(plen >> 8);
        hdr[pn_off - 1] = (uint8_t)plen;
    }
    hdr[pn_off] = (uint8_t)(pn >> 24);
    hdr[pn_off + 1] = (uint8_t)(pn >> 16);
    hdr[pn_off + 2] = (uint8_t)(pn >> 8);
    hdr[pn_off + 3] = (uint8_t)pn;
    memcpy(out, hdr, h);
    uint8_t nonce[12], tag[16];
    nonce_for(k, pn, nonce);
    dc_aes128_gcm_seal(&k->aead, nonce, hdr, h, b.p, b.len, out + h, tag);
    memcpy(out + h + b.len, tag, 16);
    size_t total = h + b.len + 16;

    uint8_t mask[16];
    dc_aes128_ecb_encrypt(&k->hp, out + pn_off + 4, mask);
    out[0] ^= mask[0] & (longh ? 0x0F : 0x1F);
    for (int i = 0; i < 4; i++) out[pn_off + i] ^= mask[1 + i];

    rec.used = true;
    rec.space = (uint8_t)s;
    rec.pn = pn;
    rec.time_us = now;
    rec.size = (uint16_t)total;
    /* Only what the peer must acknowledge is kept: an ACK alone carries
     * nothing to send again. Such a packet is built only with a free place. */
    if (rec.ack_eliciting && slot >= 0) {
        c->sent[slot] = rec;
        c->bytes_in_flight += total;
        sp->last_eliciting_sent = now;
    }
    c->stats.packets_sent++;
    c->last_tx_us = now;

    /* A client drops its Initial keys once it sends a Handshake packet. */
    if (s == SP_HANDSHAKE && !c->sp[SP_INITIAL].discarded) {
        c->sp[SP_INITIAL].discarded = true;
        keys_free(&c->tx[SP_INITIAL]);
        keys_free(&c->rx[SP_INITIAL]);
        for (int i = 0; i < MAX_SENT; i++) {
            if (c->sent[i].used && c->sent[i].space == SP_INITIAL) {
                if (c->sent[i].ack_eliciting) c->bytes_in_flight -= c->sent[i].size < c->bytes_in_flight ? c->sent[i].size : c->bytes_in_flight;
                c->sent[i].used = false;
            }
        }
    }
    return total;
}


size_t qc_send(qc_conn_t *c, uint8_t *out, size_t cap, uint64_t now)
{
    if (c->closed && !c->close_pending) return 0;
    if (cap > c->cfg.max_packet) cap = c->cfg.max_packet;
    size_t pos = 0;
    for (int s = 0; s < NSPACES; s++) {
        if (c->closed && !c->close_pending) break;
        bool initial = s == SP_INITIAL;
        size_t n = build_packet(c, s, out + pos, cap - pos, now, initial);
        pos += n;
        if (initial && n) break;               /* a padded Initial fills the datagram */
    }
    return pos;
}

/* --- timers ------------------------------------------------------------ */

static uint64_t pto_period(const qc_conn_t *c, int s)
{
    uint64_t srtt = c->rtt_init ? c->srtt : 333000;
    uint64_t var = c->rtt_init ? c->rttvar : 166500;
    uint64_t d = srtt + (4 * var > 1000 ? 4 * var : 1000);
    if (s == SP_APP) d += c->peer_max_ack_delay_us;
    return d << (c->pto_count > 10 ? 10 : c->pto_count);
}

/* A free place in the table of packets in flight, or -1. */
static int sent_free_slot(const qc_conn_t *c)
{
    for (int i = 0; i < MAX_SENT; i++) {
        if (!c->sent[i].used) return i;
    }
    return -1;
}

static bool eliciting_in_flight(const qc_conn_t *c, int s)
{
    for (int i = 0; i < MAX_SENT; i++) {
        if (c->sent[i].used && c->sent[i].space == s && c->sent[i].ack_eliciting) return true;
    }
    return false;
}

uint64_t qc_next_timeout(const qc_conn_t *c)
{
    if (c->closed) return UINT64_MAX;
    uint64_t t = c->last_rx_us + c->idle_timeout_us;
    for (int s = 0; s < NSPACES; s++) {
        const space_t *sp = &c->sp[s];
        if (sp->discarded) continue;
        if (sp->loss_time && sp->loss_time < t) t = sp->loss_time;
        bool armed = eliciting_in_flight(c, s) || (!c->tls_done && c->tx[s].ok);
        if (armed && sp->last_eliciting_sent) {
            uint64_t p = sp->last_eliciting_sent + pto_period(c, s);
            if (p < t) t = p;
        }
    }
    /* Once its PING waits to go out, the keep-alive is no deadline any more:
     * with a full table nothing goes until an acknowledgement or the
     * probe timer, and a deadline in the past kept the driver from waiting. */
    if (c->tls_done && c->cfg.keep_alive_ms && !c->sp[SP_APP].ping_pending) {
        uint64_t k = c->last_tx_us + (uint64_t)c->cfg.keep_alive_ms * 1000;
        if (k < t) t = k;
    }
    return t;
}

void qc_on_timeout(qc_conn_t *c, uint64_t now)
{
    if (c->closed) return;
    if (now >= c->last_rx_us + c->idle_timeout_us) {
        c->close_pending = false;
        conn_close(c, ERR_NO_ERROR, "idle timeout", false);
        c->close_pending = false;                  /* silent close */
        return;
    }
    for (int s = 0; s < NSPACES; s++) {
        space_t *sp = &c->sp[s];
        if (sp->discarded) continue;
        if (sp->loss_time && now >= sp->loss_time) detect_lost(c, s, now);
    }
    bool fired = false;
    for (int s = 0; s < NSPACES; s++) {
        space_t *sp = &c->sp[s];
        if (sp->discarded || !sp->last_eliciting_sent) continue;
        bool armed = eliciting_in_flight(c, s) || (!c->tls_done && c->tx[s].ok);
        if (armed && now >= sp->last_eliciting_sent + pto_period(c, s)) {
            /* A full table leaves no place for the probe: the oldest of this
             * space counts as lost; at most once a probe period. */
            if (sent_free_slot(c) < 0) {
                int oldest = -1;
                for (int i = 0; i < MAX_SENT; i++) {
                    if (c->sent[i].space == s && (oldest < 0 || c->sent[i].pn < c->sent[oldest].pn)) oldest = i;
                }
                if (oldest >= 0) on_packet_lost(c, &c->sent[oldest]);
            }
            /* probe: send the unacknowledged data again, or a PING */
            for (int i = 0; i < MAX_SENT; i++) {
                sent_t *p = &c->sent[i];
                if (p->used && p->space == s) {
                    for (int j = 0; j < p->nitems; j++) {
                        tx_t *t = item_tx(c, &p->items[j]);
                        if (t && t->buf) tx_lost(t, p->items[j].off, p->items[j].len, p->items[j].fin);
                    }
                }
            }
            sp->ping_pending = true;
            sp->last_eliciting_sent = now;
            fired = true;
        }
    }
    if (fired) c->pto_count++;
    if (c->tls_done && c->cfg.keep_alive_ms &&
        now >= c->last_tx_us + (uint64_t)c->cfg.keep_alive_ms * 1000) {
        c->sp[SP_APP].ping_pending = true;
    }
}

/* --- public ------------------------------------------------------------ */

qc_conn_t *qc_conn_new(const qc_config_t *cfg, uint64_t now)
{
    qc_conn_t *c = heap_caps_calloc(1, sizeof(*c), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!c) return NULL;
    c->cfg = *cfg;
    esp_fill_random(c->odcid, CID_LEN);
    /* A server of several cores on one port delivers a new connection's
     * packets by this byte, modulo its number of cores (the relay
     * network's steering); a core below that number is named as it is. */
    if (cfg->to_core) c->odcid[0] = cfg->core;
    esp_fill_random(c->scid, CID_LEN);
    memcpy(c->dcid, c->odcid, CID_LEN);
    c->dcid_len = CID_LEN;
    if (c->cfg.max_packet < QC_INITIAL_SIZE || c->cfg.max_packet > QC_MAX_PACKET) {
        c->cfg.max_packet = QC_MAX_PACKET;
    }
    c->idle_timeout_us = (uint64_t)(cfg->idle_timeout_ms ? cfg->idle_timeout_ms : 30000) * 1000;
    c->last_rx_us = now;
    c->peer_max_ack_delay_us = 25000;
    c->rx_limit = CONN_WINDOW;
    c->adv_streams_bidi = PEER_BIDI;
    c->adv_streams_uni = PEER_UNI;

    for (int s = 0; s < NSPACES; s++) {
        if (!rx_init(&c->crypto_rx[s], CRYPTO_RX_CAP) || !tx_init(&c->crypto_tx[s], CRYPTO_TX_CAP)) {
            qc_conn_free(c);
            return NULL;
        }
    }

    /* Initial keys from our first destination connection id (RFC 9001 5.2) */
    uint8_t initial[32], client[32], server[32];
    dc_hkdf_extract(V1_SALT, sizeof(V1_SALT), c->odcid, CID_LEN, initial);
    dc_hkdf_expand_label(initial, "client in", NULL, 0, client, 32);
    dc_hkdf_expand_label(initial, "server in", NULL, 0, server, 32);
    keys_set(&c->tx[SP_INITIAL], client);
    keys_set(&c->rx[SP_INITIAL], server);

    make_transport_params(c);
    tls13_config_t tc = {
        .server_name = cfg->server_name,
        .server_cn = cfg->server_cn,
        .server_old_name = cfg->server_old_name,
        .server_cn_suffix = cfg->server_cn_suffix,
        .alpn = cfg->alpn,
        .ca_der = cfg->ca_der, .ca_len = cfg->ca_len,
        .cert_der = cfg->cert_der, .cert_len = cfg->cert_len,
        .key = cfg->key,
        .transport_params = c->tp, .transport_params_len = c->tp_len,
        .now_ms = cfg->wall_clock_ms,
        .now_is_floor = cfg->wall_clock_is_floor,
        .resume = cfg->resume,
        .cb = { .secret = on_tls_secret, .ticket = on_tls_ticket, .ctx = c },
    };
    c->tls = tls13_client_new(&tc);
    if (!c->tls) {
        qc_conn_free(c);
        return NULL;
    }
    pull_tls_output(c);
    return c;
}

void qc_conn_free(qc_conn_t *c)
{
    if (!c) return;
    tls13_client_free(c->tls);
    for (int s = 0; s < NSPACES; s++) {
        keys_free(&c->rx[s]);
        keys_free(&c->tx[s]);
        rx_free(&c->crypto_rx[s]);
        tx_free(&c->crypto_tx[s]);
    }
    keys_free(&c->rx_next);
    for (int i = 0; i < MAX_STREAMS; i++) {
        if (c->streams[i].used) free_stream(&c->streams[i]);
    }
    free(c);
}

bool qc_is_connected(const qc_conn_t *c) { return c->tls_done && !c->closed; }

const char *qc_close_reason(const qc_conn_t *c, bool *by_peer)
{
    if (by_peer) *by_peer = c->closed_by_peer;
    return c->closed ? c->close_reason : NULL;
}
bool qc_is_closed(const qc_conn_t *c) { return c->closed && !c->close_pending; }

uint64_t qc_close_error(const qc_conn_t *c, bool *app)
{
    if (app) *app = c->close_app;
    return c->closed ? c->close_error : 0;
}
bool qc_is_resumed(const qc_conn_t *c) { return c->tls && tls13_client_resumed(c->tls); }
const char *qc_peer_name(const qc_conn_t *c) { return c->tls && c->tls_done ? tls13_client_peer_cn(c->tls) : NULL; }

void qc_close(qc_conn_t *c, uint64_t error, const char *reason)
{
    conn_close(c, error, reason, false);
}

uint32_t qc_idle_timeout_ms(const qc_conn_t *c)
{
    return (uint32_t)(c->idle_timeout_us / 1000);
}

void qc_set_keep_alive(qc_conn_t *c, uint32_t ms)
{
    c->cfg.keep_alive_ms = ms;
}

void qc_get_stats(const qc_conn_t *c, qc_stats_t *st)
{
    *st = c->stats;
    st->srtt_us = c->srtt;
    st->rttvar_us = c->rttvar;
    st->min_rtt_us = c->min_rtt;
    st->pto_count = c->pto_count;
}

static int64_t open_stream(qc_conn_t *c, bool uni)
{
    uint64_t *opened = uni ? &c->opened_uni : &c->opened_bidi;
    uint64_t limit = uni ? c->peer_streams_uni : c->peer_streams_bidi;
    if (!c->tls_done || *opened >= limit) return -1;
    int own = 0;
    for (int i = 0; i < MAX_STREAMS; i++) own += c->streams[i].used && (c->streams[i].id & 1) == 0;
    if (own >= OWN_MAX) return -1;                     /* the peer's slots stay free */
    uint64_t id = (*opened * 4) | (uni ? 2 : 0);
    if (!new_stream(c, id)) return -1;
    (*opened)++;
    return (int64_t)id;
}

int64_t qc_open_bidi(qc_conn_t *c) { return open_stream(c, false); }
int64_t qc_open_uni(qc_conn_t *c) { return open_stream(c, true); }

int64_t qc_open_uni_cap(qc_conn_t *c, uint32_t cap)
{
    int64_t id = open_stream(c, true);
    if (id < 0) return id;
    stream_t *s = find_stream(c, (uint64_t)id);
    tx_free(&s->tx);
    if (!tx_init(&s->tx, cap)) {
        tx_init(&s->tx, STREAM_TX_CAP);                /* keep the stream usable */
    }
    return id;
}

void qc_stream_set_low(qc_conn_t *c, uint64_t id)
{
    stream_t *s = find_stream(c, id);
    if (s) s->low = true;
}

size_t qc_send_backlog(const qc_conn_t *c, bool low_only)
{
    size_t n = 0;
    for (int i = 0; i < MAX_STREAMS; i++) {
        const stream_t *s = &c->streams[i];
        if (s->used && s->tx.buf && (s->id & 1) == 0 && (!low_only || s->low)) n += (size_t)(s->tx.end - s->tx.next);
    }
    return n;
}

bool qc_stream_is_open(const qc_conn_t *c, uint64_t id)
{
    for (int i = 0; i < MAX_STREAMS; i++) {
        if (c->streams[i].used && c->streams[i].id == id) return true;
    }
    return false;
}

void qc_stream_counts(const qc_conn_t *c, int *own, int *peer)
{
    int o = 0, p = 0;
    for (int i = 0; i < MAX_STREAMS; i++) {
        if (!c->streams[i].used) continue;
        if (c->streams[i].id & 1) p++;
        else o++;
    }
    *own = o;
    *peer = p;
}

uint64_t qc_last_rx_us(const qc_conn_t *c)
{
    return c->last_rx_us;
}

size_t qc_stream_room(qc_conn_t *c, uint64_t id)
{
    stream_t *s = find_stream(c, id);
    if (!s || !s->tx.buf || s->tx.fin) return 0;
    return s->tx.cap - (size_t)(s->tx.end - s->tx.base);
}

static void queue_ctrl(qc_conn_t *c, uint8_t type, uint64_t id, uint64_t code, uint64_t final)
{
    for (int i = 0; i < MAX_CTRL; i++) {
        ctrl_t *k = &c->ctrl[i];
        if (k->used) continue;
        *k = (ctrl_t){ .used = true, .pending = true, .type = type, .id = id, .code = code, .final = final };
        return;
    }
    ESP_LOGW(TAG, "no room to cancel stream %llu", (unsigned long long)id);
}

void qc_stream_cancel(qc_conn_t *c, uint64_t id, uint64_t code)
{
    stream_t *s = find_stream(c, id);
    if (!s) return;
    if (s->rx.buf && !s->rx.fin_delivered) {
        queue_ctrl(c, 0x05, id, code, 0);
        /* delivered bytes are counted; the rest up to the highest offset
         * received, and later up to the final size */
        uint64_t seen = s->rx.fin_known ? s->rx.fin_at : s->rx.hi;
        if (seen > s->rx.base) {
            c->rx_data += seen - s->rx.base;
            conn_window(c);
        }
        if (id & 1) stopped_add(c, id, seen > s->rx.base ? seen : s->rx.base);
    }
    if (s->tx.buf && !(s->tx.fin && s->tx.fin_acked)) {
        queue_ctrl(c, 0x04, id, code, s->tx.fin_sent ? s->tx.end : s->tx.next);
    }
    /* Both sides are over for us: free it now (data still arriving for
     * one of our own streams is ignored; a peer's stream is counted). */
    if (s->rx.buf) s->rx.fin_delivered = true;
    if (s->tx.buf) {
        s->tx.fin = s->tx.fin_acked = true;
        s->tx.base = s->tx.end;
    }
    maybe_free_stream(c, s);
}

size_t qc_stream_write(qc_conn_t *c, uint64_t id, const uint8_t *data, size_t len, bool fin)
{
    stream_t *s = find_stream(c, id);
    if (!s || !s->tx.buf || s->tx.fin) return 0;
    size_t n = len ? tx_write(&s->tx, data, len) : 0;
    if (fin && n == len) s->tx.fin = true;
    return n;
}

int qc_datagram_send(qc_conn_t *c, const uint8_t *data, size_t len)
{
    if (!c->tls_done || !c->peer_max_dgram || len + 3 > c->peer_max_dgram ||
        len > qc_datagram_max(c) || c->dg_count == DGRAM_QUEUE) {
        return -1;
    }
    int slot = (c->dg_head + c->dg_count) % DGRAM_QUEUE;
    memcpy(c->dgq[slot], data, len);
    c->dglen[slot] = (uint16_t)len;
    c->dg_count++;
    return 0;
}

size_t qc_datagram_max(const qc_conn_t *c)
{
    /* short header (1 + cid + 4) + AEAD tag + frame type and length */
    return c->cfg.max_packet - (1 + c->dcid_len + 4) - 16 - 3;
}
