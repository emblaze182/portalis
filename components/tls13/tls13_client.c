/*
 * TLS 1.3 client handshake for QUIC. See tls13.h for the profile.
 * References: RFC 8446 (TLS 1.3), RFC 9001 (TLS for QUIC).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dc_p256.h"
#include "dc_sha256.h"
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "tls13.h"
#include "tls13_x509.h"

#define HS_CLIENT_HELLO        1
#define HS_SERVER_HELLO        2
#define HS_NEW_SESSION_TICKET  4
#define HS_ENCRYPTED_EXT       8
#define HS_CERTIFICATE         11
#define HS_CERTIFICATE_REQUEST 13
#define HS_CERTIFICATE_VERIFY  15
#define HS_FINISHED            20

#define EXT_SERVER_NAME        0
#define EXT_SUPPORTED_GROUPS   10
#define EXT_SIG_ALGS           13
#define EXT_ALPN               16
#define EXT_PRE_SHARED_KEY     41
#define EXT_SUPPORTED_VERSIONS 43
#define EXT_PSK_MODES          45
#define EXT_KEY_SHARE          51
#define EXT_QUIC_TP            0x39

#define TLS_AES_128_GCM_SHA256 0x1301
#define GROUP_SECP256R1        0x0017
#define SIG_ECDSA_P256_SHA256  0x0403

#define IN_CAP   8192
#define OUT_CAP  4096

typedef enum {
    ST_WAIT_SH,
    ST_WAIT_EE,
    ST_WAIT_CERT_CR,
    ST_WAIT_CERT,
    ST_WAIT_CV,
    ST_WAIT_FIN,
    ST_CONNECTED,
    ST_FAILED,
} state_t;

struct tls13_client {
    tls13_config_t cfg;
    state_t state;
    int alert;
    char error[64];

    uint8_t eph_priv[32];
    uint8_t eph_pub[65];
    dc_sha256_t transcript;

    bool offered_psk;
    bool resumed;
    uint8_t psk[32];

    uint8_t early_secret[32];
    uint8_t hs_secret[32];
    uint8_t master_secret[32];
    uint8_t c_hs[32], s_hs[32];
    uint8_t c_ap[32], s_ap[32];
    uint8_t res_master[32];

    bool cert_requested;
    uint8_t cr_context[255];
    uint8_t cr_context_len;
    uint8_t peer_pub[65];
    char peer_cn[96];
    uint8_t peer_tp[512];
    size_t peer_tp_len;

    /* reassembly per level */
    uint8_t *in[TLS13_LEVELS];
    size_t in_len[TLS13_LEVELS];
    /* output per level */
    uint8_t *out[TLS13_LEVELS];
    size_t out_len[TLS13_LEVELS];
};

/* --- helpers ----------------------------------------------------------- */

static int fail(tls13_client_t *c, int alert, const char *why)
{
    if (c->state != ST_FAILED) {
        c->state = ST_FAILED;
        c->alert = alert;
        snprintf(c->error, sizeof(c->error), "%s", why);
    }
    return alert;
}

typedef struct {
    uint8_t *p;
    size_t len;
    size_t cap;
    bool overflow;
} wbuf_t;

static void w_u8(wbuf_t *w, uint8_t v)
{
    if (w->len + 1 > w->cap) { w->overflow = true; return; }
    w->p[w->len++] = v;
}
static void w_u16(wbuf_t *w, uint16_t v) { w_u8(w, v >> 8); w_u8(w, (uint8_t)v); }
static void w_u24(wbuf_t *w, uint32_t v) { w_u8(w, v >> 16); w_u16(w, (uint16_t)v); }
static void w_u32(wbuf_t *w, uint32_t v) { w_u16(w, v >> 16); w_u16(w, (uint16_t)v); }
static void w_bytes(wbuf_t *w, const void *d, size_t n)
{
    if (w->len + n > w->cap) { w->overflow = true; return; }
    memcpy(w->p + w->len, d, n);
    w->len += n;
}
/* Reserve a length field of `size` bytes; fill it with w_close(). */
static size_t w_open(wbuf_t *w, int size)
{
    size_t at = w->len;
    for (int i = 0; i < size; i++) w_u8(w, 0);
    return at;
}
static void w_close(wbuf_t *w, size_t at, int size)
{
    if (w->overflow) return;
    size_t n = w->len - at - size;
    for (int i = size - 1; i >= 0; i--) {
        w->p[at + i] = (uint8_t)n;
        n >>= 8;
    }
}

typedef struct {
    const uint8_t *p;
    size_t len;
    size_t pos;
    bool bad;
} rbuf_t;

static uint32_t r_n(rbuf_t *r, int n)
{
    if (r->bad || (size_t)n > r->len - r->pos) { r->bad = true; return 0; }
    uint32_t v = 0;
    for (int i = 0; i < n; i++) v = (v << 8) | r->p[r->pos++];
    return v;
}
static const uint8_t *r_bytes(rbuf_t *r, size_t n)
{
    /* a bad reader stays bad (it may have no buffer at all) */
    if (r->bad || n > r->len - r->pos) { r->bad = true; return NULL; }
    const uint8_t *p = r->p + r->pos;
    r->pos += n;
    return p;
}
/* A sub-reader over a length-prefixed vector. */
static rbuf_t r_vec(rbuf_t *r, int len_size)
{
    rbuf_t s = { 0 };
    size_t n = r_n(r, len_size);
    const uint8_t *p = r_bytes(r, n);
    if (!p) { s.bad = true; return s; }
    s.p = p;
    s.len = n;
    return s;
}

static void transcript_hash(const tls13_client_t *c, uint8_t out[32])
{
    dc_sha256_t copy = c->transcript;
    dc_sha256_final(&copy, out);
}

static void derive_secret(const uint8_t secret[32], const char *label,
                          const uint8_t hash[32], uint8_t out[32])
{
    dc_hkdf_expand_label(secret, label, hash, 32, out, 32);
}

static void empty_hash(uint8_t out[32])
{
    dc_sha256("", 0, out);
}

static void emit_secret(tls13_client_t *c, tls13_level_t level, bool write, const uint8_t s[32])
{
    if (c->cfg.cb.secret) {
        c->cfg.cb.secret(c->cfg.cb.ctx, level, write, s);
    }
}

/* Append a handshake message to the output at `level` and the transcript. */
static void queue_message(tls13_client_t *c, tls13_level_t level, const uint8_t *msg, size_t len)
{
    if (c->out_len[level] + len > OUT_CAP) {
        fail(c, TLS13_ALERT_INTERNAL_ERROR, "output full");
        return;
    }
    memcpy(c->out[level] + c->out_len[level], msg, len);
    c->out_len[level] += len;
    dc_sha256_update(&c->transcript, msg, len);
}

/* --- ClientHello ------------------------------------------------------- */

static int send_client_hello(tls13_client_t *c)
{
    const tls13_config_t *cfg = &c->cfg;
    uint8_t buf[OUT_CAP];
    wbuf_t w = { buf, 0, sizeof(buf), false };

    w_u8(&w, HS_CLIENT_HELLO);
    size_t body = w_open(&w, 3);
    w_u16(&w, 0x0303);
    uint8_t random[32];
    esp_fill_random(random, sizeof(random));
    w_bytes(&w, random, 32);
    w_u8(&w, 0);                                   /* legacy_session_id: empty in QUIC */
    w_u16(&w, 2);
    w_u16(&w, TLS_AES_128_GCM_SHA256);
    w_u8(&w, 1);
    w_u8(&w, 0);                                   /* null compression */
    size_t exts = w_open(&w, 2);

    if (cfg->server_name) {
        size_t n = strlen(cfg->server_name);
        w_u16(&w, EXT_SERVER_NAME);
        w_u16(&w, (uint16_t)(n + 5));
        w_u16(&w, (uint16_t)(n + 3));
        w_u8(&w, 0);                               /* host_name */
        w_u16(&w, (uint16_t)n);
        w_bytes(&w, cfg->server_name, n);
    }

    w_u16(&w, EXT_SUPPORTED_GROUPS);
    w_u16(&w, 4);
    w_u16(&w, 2);
    w_u16(&w, GROUP_SECP256R1);

    w_u16(&w, EXT_SIG_ALGS);
    w_u16(&w, 4);
    w_u16(&w, 2);
    w_u16(&w, SIG_ECDSA_P256_SHA256);

    if (cfg->alpn) {
        size_t n = strlen(cfg->alpn);
        w_u16(&w, EXT_ALPN);
        w_u16(&w, (uint16_t)(n + 3));
        w_u16(&w, (uint16_t)(n + 1));
        w_u8(&w, (uint8_t)n);
        w_bytes(&w, cfg->alpn, n);
    }

    w_u16(&w, EXT_SUPPORTED_VERSIONS);
    w_u16(&w, 3);
    w_u8(&w, 2);
    w_u16(&w, 0x0304);

    w_u16(&w, EXT_KEY_SHARE);
    w_u16(&w, 2 + 4 + 65);
    w_u16(&w, 4 + 65);
    w_u16(&w, GROUP_SECP256R1);
    w_u16(&w, 65);
    w_bytes(&w, c->eph_pub, 65);

    w_u16(&w, EXT_PSK_MODES);
    w_u16(&w, 2);
    w_u8(&w, 1);
    w_u8(&w, 1);                                   /* psk_dhe_ke */

    w_u16(&w, EXT_QUIC_TP);
    w_u16(&w, (uint16_t)cfg->transport_params_len);
    w_bytes(&w, cfg->transport_params, cfg->transport_params_len);

    /* pre_shared_key must be the last extension (RFC 8446 4.2.11) */
    size_t binder_at = 0;
    const tls13_ticket_t *t = cfg->resume;
    if (t && t->ticket_len) {
        c->offered_psk = true;
        memcpy(c->psk, t->psk, 32);
        uint32_t age_ms = (uint32_t)(cfg->now_ms - t->received_ms);
        w_u16(&w, EXT_PRE_SHARED_KEY);
        size_t ext = w_open(&w, 2);
        size_t ids = w_open(&w, 2);
        w_u16(&w, t->ticket_len);
        w_bytes(&w, t->ticket, t->ticket_len);
        w_u32(&w, age_ms + t->age_add);
        w_close(&w, ids, 2);
        binder_at = w.len;                         /* the transcript for the binder ends here */
        size_t binders = w_open(&w, 2);
        w_u8(&w, 32);
        for (int i = 0; i < 32; i++) w_u8(&w, 0);  /* filled below */
        w_close(&w, binders, 2);
        w_close(&w, ext, 2);
    }
    w_close(&w, exts, 2);
    w_close(&w, body, 3);
    if (w.overflow) {
        return fail(c, TLS13_ALERT_INTERNAL_ERROR, "ClientHello too large");
    }

    /* early secret: from the PSK, or from zeros */
    uint8_t zeros[32] = { 0 };
    dc_hkdf_extract(zeros, 32, c->offered_psk ? c->psk : zeros, 32, c->early_secret);

    if (c->offered_psk) {
        /* binder = HMAC(finished_key(binder_key), Hash(truncated ClientHello)) */
        uint8_t eh[32], binder_key[32], fk[32], th[32], binder[32];
        empty_hash(eh);
        derive_secret(c->early_secret, "res binder", eh, binder_key);
        dc_hkdf_expand_label(binder_key, "finished", NULL, 0, fk, 32);
        dc_sha256_t h = c->transcript;
        dc_sha256_update(&h, buf, binder_at);
        dc_sha256_final(&h, th);
        dc_hmac_sha256(fk, 32, th, 32, binder);
        memcpy(buf + binder_at + 3, binder, 32);   /* after binders length (2) and binder length (1) */
    }

    queue_message(c, TLS13_LEVEL_INITIAL, buf, w.len);
    return c->state == ST_FAILED ? c->alert : 0;
}

/* --- ServerHello ------------------------------------------------------- */

static const uint8_t HRR_RANDOM[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};

static int on_server_hello(tls13_client_t *c, const uint8_t *msg, size_t len)
{
    rbuf_t r = { msg + 4, len - 4, 0, false };
    r_n(&r, 2);                                    /* legacy_version */
    const uint8_t *random = r_bytes(&r, 32);
    rbuf_t sid = r_vec(&r, 1);
    uint16_t suite = (uint16_t)r_n(&r, 2);
    uint8_t comp = (uint8_t)r_n(&r, 1);
    rbuf_t exts = r_vec(&r, 2);
    if (r.bad || sid.bad || exts.bad) {
        return fail(c, TLS13_ALERT_DECODE_ERROR, "bad ServerHello");
    }
    if (memcmp(random, HRR_RANDOM, 32) == 0) {
        return fail(c, TLS13_ALERT_HANDSHAKE_FAILURE, "HelloRetryRequest not supported");
    }
    if (sid.len != 0 || suite != TLS_AES_128_GCM_SHA256 || comp != 0) {
        return fail(c, TLS13_ALERT_ILLEGAL_PARAMETER, "ServerHello parameters");
    }

    bool tls13 = false;
    const uint8_t *share = NULL;
    while (exts.pos < exts.len) {
        uint16_t type = (uint16_t)r_n(&exts, 2);
        rbuf_t e = r_vec(&exts, 2);
        if (exts.bad || e.bad) {
            return fail(c, TLS13_ALERT_DECODE_ERROR, "ServerHello extensions");
        }
        if (type == EXT_SUPPORTED_VERSIONS) {
            tls13 = r_n(&e, 2) == 0x0304;
        } else if (type == EXT_KEY_SHARE) {
            uint16_t group = (uint16_t)r_n(&e, 2);
            rbuf_t key = r_vec(&e, 2);
            if (group != GROUP_SECP256R1 || key.bad || key.len != 65) {
                return fail(c, TLS13_ALERT_ILLEGAL_PARAMETER, "key share");
            }
            share = key.p;
        } else if (type == EXT_PRE_SHARED_KEY) {
            if (!c->offered_psk || r_n(&e, 2) != 0) {
                return fail(c, TLS13_ALERT_ILLEGAL_PARAMETER, "pre_shared_key");
            }
            c->resumed = true;
        }
    }
    if (!tls13) {
        return fail(c, TLS13_ALERT_ILLEGAL_PARAMETER, "not TLS 1.3");
    }
    if (!share) {
        return fail(c, TLS13_ALERT_MISSING_EXTENSION, "no key share");
    }

    uint8_t ecdhe[32];
    if (dc_p256_ecdh(c->eph_priv, share, ecdhe) != 0) {
        return fail(c, TLS13_ALERT_ILLEGAL_PARAMETER, "bad server key");
    }
    memset(c->eph_priv, 0, sizeof(c->eph_priv));

    dc_sha256_update(&c->transcript, msg, len);
    uint8_t th[32], eh[32], derived[32];
    transcript_hash(c, th);
    empty_hash(eh);
    derive_secret(c->early_secret, "derived", eh, derived);
    dc_hkdf_extract(derived, 32, ecdhe, 32, c->hs_secret);
    memset(ecdhe, 0, sizeof(ecdhe));
    derive_secret(c->hs_secret, "c hs traffic", th, c->c_hs);
    derive_secret(c->hs_secret, "s hs traffic", th, c->s_hs);
    emit_secret(c, TLS13_LEVEL_HANDSHAKE, false, c->s_hs);
    emit_secret(c, TLS13_LEVEL_HANDSHAKE, true, c->c_hs);
    c->state = ST_WAIT_EE;
    return 0;
}

/* --- EncryptedExtensions, CertificateRequest, Certificate ------------- */

static int on_encrypted_extensions(tls13_client_t *c, const uint8_t *msg, size_t len)
{
    rbuf_t r = { msg + 4, len - 4, 0, false };
    rbuf_t exts = r_vec(&r, 2);
    if (r.bad || exts.bad || r.pos != r.len) {
        return fail(c, TLS13_ALERT_DECODE_ERROR, "bad EncryptedExtensions");
    }
    bool alpn_ok = c->cfg.alpn == NULL, tp = false;
    while (exts.pos < exts.len) {
        uint16_t type = (uint16_t)r_n(&exts, 2);
        rbuf_t e = r_vec(&exts, 2);
        if (exts.bad || e.bad) {
            return fail(c, TLS13_ALERT_DECODE_ERROR, "EncryptedExtensions");
        }
        if (type == EXT_ALPN && c->cfg.alpn) {
            rbuf_t list = r_vec(&e, 2);
            rbuf_t proto = r_vec(&list, 1);
            size_t n = strlen(c->cfg.alpn);
            alpn_ok = !list.bad && !proto.bad && proto.len == n && memcmp(proto.p, c->cfg.alpn, n) == 0;
        } else if (type == EXT_QUIC_TP) {
            if (e.len > sizeof(c->peer_tp)) {
                return fail(c, TLS13_ALERT_INTERNAL_ERROR, "transport parameters too large");
            }
            memcpy(c->peer_tp, e.p, e.len);
            c->peer_tp_len = e.len;
            tp = true;
        }
    }
    if (!alpn_ok) {
        return fail(c, TLS13_ALERT_NO_APPLICATION_PROTOCOL, "ALPN");
    }
    if (!tp) {
        return fail(c, TLS13_ALERT_MISSING_EXTENSION, "no transport parameters");
    }
    dc_sha256_update(&c->transcript, msg, len);
    c->state = c->resumed ? ST_WAIT_FIN : ST_WAIT_CERT_CR;
    return 0;
}

static int on_certificate_request(tls13_client_t *c, const uint8_t *msg, size_t len)
{
    rbuf_t r = { msg + 4, len - 4, 0, false };
    rbuf_t ctx = r_vec(&r, 1);
    rbuf_t exts = r_vec(&r, 2);
    if (r.bad || ctx.bad || exts.bad) {
        return fail(c, TLS13_ALERT_DECODE_ERROR, "bad CertificateRequest");
    }
    bool ecdsa = false;
    while (exts.pos < exts.len) {
        uint16_t type = (uint16_t)r_n(&exts, 2);
        rbuf_t e = r_vec(&exts, 2);
        if (exts.bad || e.bad) {                   /* else a cut-off extension loops for ever */
            return fail(c, TLS13_ALERT_DECODE_ERROR, "CertificateRequest extensions");
        }
        if (type == EXT_SIG_ALGS) {
            rbuf_t list = r_vec(&e, 2);
            while (!list.bad && list.pos < list.len) {
                ecdsa |= r_n(&list, 2) == SIG_ECDSA_P256_SHA256;
            }
        }
    }
    if (!ecdsa) {
        return fail(c, TLS13_ALERT_HANDSHAKE_FAILURE, "server takes no ECDSA P-256");
    }
    c->cert_requested = true;
    c->cr_context_len = (uint8_t)ctx.len;
    memcpy(c->cr_context, ctx.p, ctx.len);
    dc_sha256_update(&c->transcript, msg, len);
    c->state = ST_WAIT_CERT;
    return 0;
}

static int on_certificate(tls13_client_t *c, const uint8_t *msg, size_t len)
{
    rbuf_t r = { msg + 4, len - 4, 0, false };
    rbuf_t ctx = r_vec(&r, 1);
    rbuf_t list = r_vec(&r, 3);
    if (r.bad || ctx.bad || list.bad || ctx.len != 0) {
        return fail(c, TLS13_ALERT_DECODE_ERROR, "bad Certificate");
    }
    rbuf_t leaf_der = r_vec(&list, 3);
    r_vec(&list, 2);                               /* leaf's extensions */
    if (list.bad || leaf_der.bad) {
        return fail(c, TLS13_ALERT_DECODE_ERROR, "bad certificate entry");
    }

    x509_cert_t ca, leaf;
    if (x509_parse(c->cfg.ca_der, c->cfg.ca_len, &ca) != 0) {
        return fail(c, TLS13_ALERT_INTERNAL_ERROR, "our CA does not parse");
    }
    if (x509_parse(leaf_der.p, leaf_der.len, &leaf) != 0) {
        return fail(c, TLS13_ALERT_BAD_CERTIFICATE, "server certificate does not parse");
    }
    /* One issuer signs servers directly; further
     * certificates in the list are not needed and are ignored. */
    if (!x509_signed_by(&leaf, &ca)) {
        return fail(c, TLS13_ALERT_UNKNOWN_CA, "server certificate not from our issuer");
    }
    if (!x509_valid_at(&leaf, c->cfg.now_ms / 1000, c->cfg.now_is_floor)) {
        return fail(c, TLS13_ALERT_CERTIFICATE_EXPIRED, "server certificate not valid now");
    }
    const char *suffix = c->cfg.server_cn_suffix;
    if (suffix) {
        size_t n = strlen(leaf.cn), sl = strlen(suffix);
        if (n <= sl || strcmp(leaf.cn + n - sl, suffix) != 0 || !x509_has_dns_name(&leaf, leaf.cn)) {
            return fail(c, TLS13_ALERT_BAD_CERTIFICATE, "server of another role or network");
        }
    }
    const char *old = c->cfg.server_old_name;
    bool old_ok = suffix || (old && x509_has_dns_name(&leaf, old) && strcmp(leaf.cn, old) == 0);
    if (!old_ok && c->cfg.server_name && !x509_has_dns_name(&leaf, c->cfg.server_name)) {
        return fail(c, TLS13_ALERT_BAD_CERTIFICATE, "server name not in certificate");
    }
    if (!old_ok && c->cfg.server_cn && strcmp(leaf.cn, c->cfg.server_cn) != 0) {
        return fail(c, TLS13_ALERT_BAD_CERTIFICATE, "server role or name wrong");
    }
    memcpy(c->peer_pub, leaf.pub, 65);
    snprintf(c->peer_cn, sizeof(c->peer_cn), "%s", leaf.cn);
    dc_sha256_update(&c->transcript, msg, len);
    c->state = ST_WAIT_CV;
    return 0;
}

static void cv_content(const char *who, const uint8_t th[32], uint8_t hash[32])
{
    /* 64 spaces, context string, a zero byte, the transcript hash */
    dc_sha256_t h;
    dc_sha256_init(&h);
    uint8_t spaces[64];
    memset(spaces, 0x20, sizeof(spaces));
    dc_sha256_update(&h, spaces, sizeof(spaces));
    char ctx[48];
    int n = snprintf(ctx, sizeof(ctx), "TLS 1.3, %s CertificateVerify", who);
    dc_sha256_update(&h, ctx, n + 1);              /* including the zero byte */
    dc_sha256_update(&h, th, 32);
    dc_sha256_final(&h, hash);
}

static int on_certificate_verify(tls13_client_t *c, const uint8_t *msg, size_t len)
{
    rbuf_t r = { msg + 4, len - 4, 0, false };
    uint16_t scheme = (uint16_t)r_n(&r, 2);
    rbuf_t sig = r_vec(&r, 2);
    if (r.bad || sig.bad) {
        return fail(c, TLS13_ALERT_DECODE_ERROR, "bad CertificateVerify");
    }
    if (scheme != SIG_ECDSA_P256_SHA256) {
        return fail(c, TLS13_ALERT_ILLEGAL_PARAMETER, "signature scheme");
    }
    uint8_t th[32], hash[32], rr[32], ss[32];
    transcript_hash(c, th);
    cv_content("server", th, hash);
    if (x509_ecdsa_sig_decode(sig.p, sig.len, rr, ss) != 0 ||
        dc_p256_verify(c->peer_pub, hash, rr, ss) != 0) {
        return fail(c, TLS13_ALERT_DECRYPT_ERROR, "server signature wrong");
    }
    dc_sha256_update(&c->transcript, msg, len);
    c->state = ST_WAIT_FIN;
    return 0;
}

/* --- Finished, then our flight ---------------------------------------- */

static void finished_mac(const uint8_t base[32], const uint8_t th[32], uint8_t out[32])
{
    uint8_t fk[32];
    dc_hkdf_expand_label(base, "finished", NULL, 0, fk, 32);
    dc_hmac_sha256(fk, 32, th, 32, out);
    memset(fk, 0, sizeof(fk));
}

static void send_client_flight(tls13_client_t *c)
{
    uint8_t buf[OUT_CAP];
    if (c->cert_requested) {
        wbuf_t w = { buf, 0, sizeof(buf), false };
        w_u8(&w, HS_CERTIFICATE);
        size_t body = w_open(&w, 3);
        w_u8(&w, c->cr_context_len);
        w_bytes(&w, c->cr_context, c->cr_context_len);
        size_t list = w_open(&w, 3);
        if (c->cfg.cert_der && c->cfg.cert_len) {
            w_u24(&w, (uint32_t)c->cfg.cert_len);
            w_bytes(&w, c->cfg.cert_der, c->cfg.cert_len);
            w_u16(&w, 0);
        }
        w_close(&w, list, 3);
        w_close(&w, body, 3);
        if (w.overflow) {
            fail(c, TLS13_ALERT_INTERNAL_ERROR, "certificate too large");
            return;
        }
        queue_message(c, TLS13_LEVEL_HANDSHAKE, buf, w.len);

        if (c->cfg.cert_der && c->cfg.cert_len) {
            uint8_t th[32], hash[32], rr[32], ss[32], der[80];
            transcript_hash(c, th);
            cv_content("client", th, hash);
            if (dc_p256_sign(c->cfg.key, hash, rr, ss) != 0) {
                fail(c, TLS13_ALERT_INTERNAL_ERROR, "signing failed");
                return;
            }
            size_t n = x509_ecdsa_sig_encode(rr, ss, der, sizeof(der));
            wbuf_t v = { buf, 0, sizeof(buf), false };
            w_u8(&v, HS_CERTIFICATE_VERIFY);
            size_t vb = w_open(&v, 3);
            w_u16(&v, SIG_ECDSA_P256_SHA256);
            w_u16(&v, (uint16_t)n);
            w_bytes(&v, der, n);
            w_close(&v, vb, 3);
            queue_message(c, TLS13_LEVEL_HANDSHAKE, buf, v.len);
        }
    }

    uint8_t th[32], mac[32];
    transcript_hash(c, th);
    finished_mac(c->c_hs, th, mac);
    wbuf_t f = { buf, 0, sizeof(buf), false };
    w_u8(&f, HS_FINISHED);
    w_u24(&f, 32);
    w_bytes(&f, mac, 32);
    queue_message(c, TLS13_LEVEL_HANDSHAKE, buf, f.len);

    transcript_hash(c, th);
    derive_secret(c->master_secret, "res master", th, c->res_master);
}

static int on_finished(tls13_client_t *c, const uint8_t *msg, size_t len)
{
    if (len != 4 + 32) {
        return fail(c, TLS13_ALERT_DECODE_ERROR, "bad Finished");
    }
    uint8_t th[32], mac[32];
    transcript_hash(c, th);
    finished_mac(c->s_hs, th, mac);
    if (!dc_equal(mac, msg + 4, 32)) {
        return fail(c, TLS13_ALERT_DECRYPT_ERROR, "server Finished wrong");
    }
    dc_sha256_update(&c->transcript, msg, len);

    /* application secrets: transcript through the server's Finished */
    uint8_t eh[32], derived[32], zeros[32] = { 0 };
    empty_hash(eh);
    derive_secret(c->hs_secret, "derived", eh, derived);
    dc_hkdf_extract(derived, 32, zeros, 32, c->master_secret);
    transcript_hash(c, th);
    derive_secret(c->master_secret, "c ap traffic", th, c->c_ap);
    derive_secret(c->master_secret, "s ap traffic", th, c->s_ap);

    send_client_flight(c);
    if (c->state == ST_FAILED) {
        return c->alert;
    }
    emit_secret(c, TLS13_LEVEL_APP, false, c->s_ap);
    emit_secret(c, TLS13_LEVEL_APP, true, c->c_ap);
    c->state = ST_CONNECTED;
    return 0;
}

static int on_new_session_ticket(tls13_client_t *c, const uint8_t *msg, size_t len)
{
    rbuf_t r = { msg + 4, len - 4, 0, false };
    tls13_ticket_t *t = heap_caps_calloc(1, sizeof(*t), MALLOC_CAP_DEFAULT);
    if (!t) {
        return 0;                                  /* a lost ticket is not an error */
    }
    t->lifetime_s = r_n(&r, 4);
    t->age_add = r_n(&r, 4);
    rbuf_t nonce = r_vec(&r, 1);
    rbuf_t ticket = r_vec(&r, 2);
    r_vec(&r, 2);                                  /* extensions */
    if (r.bad || nonce.bad || ticket.bad) {
        free(t);
        return fail(c, TLS13_ALERT_DECODE_ERROR, "bad NewSessionTicket");
    }
    if (ticket.len <= sizeof(t->ticket) && c->cfg.cb.ticket) {
        dc_hkdf_expand_label(c->res_master, "resumption", nonce.p, nonce.len, t->psk, 32);
        memcpy(t->ticket, ticket.p, ticket.len);
        t->ticket_len = (uint16_t)ticket.len;
        t->received_ms = c->cfg.now_ms;
        snprintf(t->server_name, sizeof(t->server_name), "%s",
                 c->cfg.server_name ? c->cfg.server_name : "");
        c->cfg.cb.ticket(c->cfg.cb.ctx, t);
    }
    memset(t, 0, sizeof(*t));
    free(t);
    return 0;
}

/* --- dispatch ---------------------------------------------------------- */

static int handle(tls13_client_t *c, tls13_level_t level, const uint8_t *msg, size_t len)
{
    uint8_t type = msg[0];
    switch (c->state) {
    case ST_WAIT_SH:
        if (level == TLS13_LEVEL_INITIAL && type == HS_SERVER_HELLO) return on_server_hello(c, msg, len);
        break;
    case ST_WAIT_EE:
        if (level == TLS13_LEVEL_HANDSHAKE && type == HS_ENCRYPTED_EXT) return on_encrypted_extensions(c, msg, len);
        break;
    case ST_WAIT_CERT_CR:
        if (level == TLS13_LEVEL_HANDSHAKE && type == HS_CERTIFICATE_REQUEST) return on_certificate_request(c, msg, len);
        if (level == TLS13_LEVEL_HANDSHAKE && type == HS_CERTIFICATE) return on_certificate(c, msg, len);
        break;
    case ST_WAIT_CERT:
        if (level == TLS13_LEVEL_HANDSHAKE && type == HS_CERTIFICATE) return on_certificate(c, msg, len);
        break;
    case ST_WAIT_CV:
        if (level == TLS13_LEVEL_HANDSHAKE && type == HS_CERTIFICATE_VERIFY) return on_certificate_verify(c, msg, len);
        break;
    case ST_WAIT_FIN:
        if (level == TLS13_LEVEL_HANDSHAKE && type == HS_FINISHED) return on_finished(c, msg, len);
        break;
    case ST_CONNECTED:
        if (level == TLS13_LEVEL_APP && type == HS_NEW_SESSION_TICKET) return on_new_session_ticket(c, msg, len);
        break;
    default:
        break;
    }
    return fail(c, TLS13_ALERT_UNEXPECTED_MESSAGE, "unexpected handshake message");
}

int tls13_client_input(tls13_client_t *c, tls13_level_t level, const uint8_t *data, size_t len)
{
    if (c->state == ST_FAILED) {
        return c->alert;
    }
    if (level >= TLS13_LEVELS || level == 1) {
        return fail(c, TLS13_ALERT_INTERNAL_ERROR, "bad level");
    }
    if (c->in_len[level] + len > IN_CAP) {
        return fail(c, TLS13_ALERT_INTERNAL_ERROR, "handshake message too large");
    }
    memcpy(c->in[level] + c->in_len[level], data, len);
    c->in_len[level] += len;

    size_t pos = 0;
    while (c->in_len[level] - pos >= 4) {
        const uint8_t *m = c->in[level] + pos;
        size_t body = ((size_t)m[1] << 16) | (m[2] << 8) | m[3];
        if (c->in_len[level] - pos < 4 + body) {
            break;
        }
        int ret = handle(c, level, m, 4 + body);
        if (ret) {
            return ret;
        }
        pos += 4 + body;
    }
    memmove(c->in[level], c->in[level] + pos, c->in_len[level] - pos);
    c->in_len[level] -= pos;
    return 0;
}

/* --- lifecycle and accessors ------------------------------------------ */

tls13_client_t *tls13_client_new(const tls13_config_t *cfg)
{
    tls13_client_t *c = heap_caps_calloc(1, sizeof(*c), MALLOC_CAP_DEFAULT);
    if (!c) {
        return NULL;
    }
    c->cfg = *cfg;
    for (int i = 0; i < TLS13_LEVELS; i++) {
        if (i == 1) continue;                      /* no 0-RTT */
        c->in[i] = heap_caps_malloc(IN_CAP, MALLOC_CAP_DEFAULT);
        c->out[i] = heap_caps_malloc(OUT_CAP, MALLOC_CAP_DEFAULT);
        if (!c->in[i] || !c->out[i]) {
            tls13_client_free(c);
            return NULL;
        }
    }
    dc_sha256_init(&c->transcript);
    if (dc_p256_keygen(c->eph_priv, c->eph_pub) != 0 || send_client_hello(c) != 0) {
        tls13_client_free(c);
        return NULL;
    }
    c->state = ST_WAIT_SH;
    return c;
}

void tls13_client_free(tls13_client_t *c)
{
    if (!c) {
        return;
    }
    for (int i = 0; i < TLS13_LEVELS; i++) {
        free(c->in[i]);
        free(c->out[i]);
    }
    memset(c, 0, sizeof(*c));
    free(c);
}

size_t tls13_client_output(tls13_client_t *c, tls13_level_t level, const uint8_t **data)
{
    if (level >= TLS13_LEVELS || !c->out[level]) {
        return 0;
    }
    *data = c->out[level];
    return c->out_len[level];
}

void tls13_client_sent(tls13_client_t *c, tls13_level_t level, size_t len)
{
    if (level >= TLS13_LEVELS || !c->out[level] || len > c->out_len[level]) {
        return;
    }
    memmove(c->out[level], c->out[level] + len, c->out_len[level] - len);
    c->out_len[level] -= len;
}

bool tls13_client_done(const tls13_client_t *c) { return c->state == ST_CONNECTED; }
bool tls13_client_resumed(const tls13_client_t *c) { return c->resumed; }
int tls13_client_alert(const tls13_client_t *c) { return c->alert; }
const char *tls13_client_error(const tls13_client_t *c) { return c->error; }
const char *tls13_client_peer_cn(const tls13_client_t *c) { return c->peer_cn; }

const uint8_t *tls13_client_peer_params(const tls13_client_t *c, size_t *len)
{
    *len = c->peer_tp_len;
    return c->peer_tp;
}
