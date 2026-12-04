#include <ctype.h>
#include <string.h>
#include "dc_p256.h"
#include "dc_sha256.h"
#include "tls13_x509.h"

/* OIDs, DER contents only */
static const uint8_t OID_EC_PUBKEY[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
static const uint8_t OID_P256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
static const uint8_t OID_ECDSA_SHA256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
static const uint8_t OID_CN[] = { 0x55, 0x04, 0x03 };
static const uint8_t OID_SAN[] = { 0x55, 0x1D, 0x11 };
static const uint8_t OID_BASIC_CONSTRAINTS[] = { 0x55, 0x1D, 0x13 };

/* --- DER reader -------------------------------------------------------- */

typedef struct {
    const uint8_t *p;
    const uint8_t *end;
} der_t;

typedef struct {
    uint8_t tag;
    const uint8_t *val;    /* contents */
    size_t len;
    const uint8_t *tlv;    /* whole element */
    size_t tlv_len;
} der_elem_t;

static int der_next(der_t *d, der_elem_t *e)
{
    const uint8_t *p = d->p;
    if (d->end - p < 2) {
        return -1;
    }
    e->tlv = p;
    e->tag = *p++;
    size_t len = *p++;
    if (len & 0x80) {
        int n = len & 0x7F;
        if (n < 1 || n > 3 || d->end - p < n) {
            return -1;
        }
        len = 0;
        while (n--) {
            len = (len << 8) | *p++;
        }
    }
    if ((size_t)(d->end - p) < len) {
        return -1;
    }
    e->val = p;
    e->len = len;
    e->tlv_len = (size_t)(p + len - e->tlv);
    d->p = p + len;
    return 0;
}

static int der_expect(der_t *d, uint8_t tag, der_elem_t *e)
{
    return (der_next(d, e) == 0 && e->tag == tag) ? 0 : -1;
}

static der_t der_in(const der_elem_t *e)
{
    der_t d = { e->val, e->val + e->len };
    return d;
}

static bool oid_is(const der_elem_t *e, const uint8_t *oid, size_t len)
{
    return e->tag == 0x06 && e->len == len && memcmp(e->val, oid, len) == 0;
}

/* --- time -------------------------------------------------------------- */

static int64_t days_from_civil(int y, int m, int d)
{
    y -= m <= 2;
    int era = (y >= 0 ? y : y - 399) / 400;
    int yoe = y - era * 400;
    int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + doe - 719468;
}

static int digits(const uint8_t *s, int n)
{
    int v = 0;
    for (int i = 0; i < n; i++) {
        if (!isdigit(s[i])) {
            return -1;
        }
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

static int parse_time(const der_elem_t *e, int64_t *out)
{
    const uint8_t *s = e->val;
    int y;
    if (e->tag == 0x17 && e->len == 13 && s[12] == 'Z') {          /* UTCTime */
        y = digits(s, 2);
        y += y < 50 ? 2000 : 1900;
        s += 2;
    } else if (e->tag == 0x18 && e->len == 15 && s[14] == 'Z') {   /* GeneralizedTime */
        y = digits(s, 4);
        s += 4;
    } else {
        return -1;
    }
    int mo = digits(s, 2), d = digits(s + 2, 2), h = digits(s + 4, 2);
    int mi = digits(s + 6, 2), se = digits(s + 8, 2);
    if (y < 0 || mo < 1 || d < 1 || h < 0 || mi < 0 || se < 0) {
        return -1;
    }
    *out = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se;
    return 0;
}

/* --- ECDSA signature encoding ----------------------------------------- */

static int int_to_32(const der_elem_t *e, uint8_t out[32])
{
    const uint8_t *v = e->val;
    size_t n = e->len;
    if (e->tag != 0x02 || n == 0) {
        return -1;
    }
    while (n > 1 && v[0] == 0) {
        v++;
        n--;
    }
    if (n > 32) {
        return -1;
    }
    memset(out, 0, 32);
    memcpy(out + 32 - n, v, n);
    return 0;
}

int x509_ecdsa_sig_decode(const uint8_t *der, size_t len, uint8_t r[32], uint8_t s[32])
{
    der_t d = { der, der + len };
    der_elem_t seq, er, es;
    if (der_expect(&d, 0x30, &seq) != 0 || d.p != d.end) {
        return -1;
    }
    der_t in = der_in(&seq);
    if (der_next(&in, &er) != 0 || der_next(&in, &es) != 0 || in.p != in.end) {
        return -1;
    }
    return (int_to_32(&er, r) == 0 && int_to_32(&es, s) == 0) ? 0 : -1;
}

static size_t put_int(const uint8_t v[32], uint8_t *out)
{
    int i = 0;
    while (i < 31 && v[i] == 0) {
        i++;
    }
    size_t n = 32 - i;
    bool pad = v[i] & 0x80;
    out[0] = 0x02;
    out[1] = (uint8_t)(n + pad);
    size_t o = 2;
    if (pad) {
        out[o++] = 0;
    }
    memcpy(out + o, v + i, n);
    return o + n;
}

size_t x509_ecdsa_sig_encode(const uint8_t r[32], const uint8_t s[32], uint8_t *out, size_t cap)
{
    uint8_t body[2 * 35];
    size_t n = put_int(r, body);
    n += put_int(s, body + n);
    if (cap < n + 2) {
        return 0;
    }
    out[0] = 0x30;
    out[1] = (uint8_t)n;
    memcpy(out + 2, body, n);
    return n + 2;
}

/* --- certificate ------------------------------------------------------- */

static void find_cn(const der_elem_t *name, char *cn, size_t cap)
{
    cn[0] = '\0';
    der_t rdns = der_in(name);
    der_elem_t set;
    while (der_next(&rdns, &set) == 0) {
        der_t s = der_in(&set);
        der_elem_t atv;
        while (der_next(&s, &atv) == 0) {
            der_t a = der_in(&atv);
            der_elem_t oid, val;
            if (der_next(&a, &oid) == 0 && der_next(&a, &val) == 0 && oid_is(&oid, OID_CN, sizeof(OID_CN))) {
                size_t n = val.len < cap - 1 ? val.len : cap - 1;
                memcpy(cn, val.val, n);
                cn[n] = '\0';
            }
        }
    }
}

static int parse_extensions(const der_elem_t *a3, x509_cert_t *c)
{
    der_t outer = der_in(a3);
    der_elem_t list;
    if (der_expect(&outer, 0x30, &list) != 0) {
        return -1;
    }
    der_t exts = der_in(&list);
    der_elem_t ext;
    while (der_next(&exts, &ext) == 0) {
        der_t e = der_in(&ext);
        der_elem_t oid, x, value;
        if (der_expect(&e, 0x06, &oid) != 0 || der_next(&e, &x) != 0) {
            return -1;
        }
        if (x.tag == 0x01) {                       /* critical flag */
            if (der_next(&e, &value) != 0) {
                return -1;
            }
        } else {
            value = x;
        }
        if (value.tag != 0x04) {
            return -1;
        }
        der_t v = der_in(&value);
        der_elem_t inner;
        if (oid_is(&oid, OID_SAN, sizeof(OID_SAN))) {
            if (der_expect(&v, 0x30, &inner) == 0) {
                c->san = inner.val;
                c->san_len = inner.len;
            }
        } else if (oid_is(&oid, OID_BASIC_CONSTRAINTS, sizeof(OID_BASIC_CONSTRAINTS))) {
            if (der_expect(&v, 0x30, &inner) == 0) {
                der_t bc = der_in(&inner);
                der_elem_t ca;
                if (der_next(&bc, &ca) == 0 && ca.tag == 0x01 && ca.len == 1 && ca.val[0]) {
                    c->is_ca = true;
                }
            }
        }
    }
    return 0;
}

int x509_parse(const uint8_t *der, size_t len, x509_cert_t *c)
{
    memset(c, 0, sizeof(*c));
    der_t d = { der, der + len };
    der_elem_t cert, tbs, sigalg, sigval, e;
    if (der_expect(&d, 0x30, &cert) != 0) {
        return -1;
    }
    der_t cd = der_in(&cert);
    if (der_expect(&cd, 0x30, &tbs) != 0 || der_expect(&cd, 0x30, &sigalg) != 0 ||
        der_expect(&cd, 0x03, &sigval) != 0) {
        return -1;
    }
    c->tbs = tbs.tlv;
    c->tbs_len = tbs.tlv_len;

    /* outer signature: ecdsa-with-SHA256, BIT STRING with no unused bits */
    der_t sa = der_in(&sigalg);
    if (der_next(&sa, &e) != 0 || !oid_is(&e, OID_ECDSA_SHA256, sizeof(OID_ECDSA_SHA256))) {
        return -1;
    }
    if (sigval.len < 2 || sigval.val[0] != 0 ||
        x509_ecdsa_sig_decode(sigval.val + 1, sigval.len - 1, c->sig_r, c->sig_s) != 0) {
        return -1;
    }

    der_t t = der_in(&tbs);
    if (der_next(&t, &e) != 0) {
        return -1;
    }
    if (e.tag == 0xA0 && der_next(&t, &e) != 0) {            /* version, then serial */
        return -1;
    }
    if (e.tag != 0x02) {
        return -1;
    }
    der_elem_t alg, issuer, validity, subject, spki;
    if (der_expect(&t, 0x30, &alg) != 0 || der_expect(&t, 0x30, &issuer) != 0 ||
        der_expect(&t, 0x30, &validity) != 0 || der_expect(&t, 0x30, &subject) != 0 ||
        der_expect(&t, 0x30, &spki) != 0) {
        return -1;
    }
    c->issuer = issuer.tlv;
    c->issuer_len = issuer.tlv_len;
    c->subject = subject.tlv;
    c->subject_len = subject.tlv_len;
    find_cn(&subject, c->cn, sizeof(c->cn));

    der_t v = der_in(&validity);
    der_elem_t nb, na;
    if (der_next(&v, &nb) != 0 || der_next(&v, &na) != 0 ||
        parse_time(&nb, &c->not_before) != 0 || parse_time(&na, &c->not_after) != 0) {
        return -1;
    }

    der_t k = der_in(&spki);
    der_elem_t kalg, kbits, o1, o2;
    if (der_expect(&k, 0x30, &kalg) != 0 || der_expect(&k, 0x03, &kbits) != 0) {
        return -1;
    }
    der_t ka = der_in(&kalg);
    if (der_next(&ka, &o1) != 0 || der_next(&ka, &o2) != 0 ||
        !oid_is(&o1, OID_EC_PUBKEY, sizeof(OID_EC_PUBKEY)) || !oid_is(&o2, OID_P256, sizeof(OID_P256))) {
        return -1;
    }
    if (kbits.len != 66 || kbits.val[0] != 0 || kbits.val[1] != 0x04) {
        return -1;
    }
    memcpy(c->pub, kbits.val + 1, 65);

    while (der_next(&t, &e) == 0) {
        if (e.tag == 0xA3 && parse_extensions(&e, c) != 0) {
            return -1;
        }
    }
    return 0;
}

bool x509_signed_by(const x509_cert_t *c, const x509_cert_t *issuer)
{
    if (c->issuer_len != issuer->subject_len ||
        memcmp(c->issuer, issuer->subject, c->issuer_len) != 0) {
        return false;
    }
    uint8_t hash[32];
    dc_sha256(c->tbs, c->tbs_len, hash);
    return dc_p256_verify(issuer->pub, hash, c->sig_r, c->sig_s) == 0;
}

bool x509_valid_at(const x509_cert_t *c, int64_t now_s, bool floor_only)
{
    if (now_s > c->not_after) return false;
    return floor_only || now_s >= c->not_before;
}

bool x509_has_dns_name(const x509_cert_t *c, const char *name)
{
    if (!c->san || !name) {
        return false;
    }
    size_t n = strlen(name);
    der_t d = { c->san, c->san + c->san_len };
    der_elem_t gn;
    while (der_next(&d, &gn) == 0) {
        if (gn.tag == 0x82 && gn.len == n) {           /* [2] dNSName */
            bool eq = true;
            for (size_t i = 0; i < n && eq; i++) {
                eq = tolower(gn.val[i]) == tolower((unsigned char)name[i]);
            }
            if (eq) {
                return true;
            }
        }
    }
    return false;
}

/* --- PKCS#10 ----------------------------------------------------------- */

/* Write tag + length + contents at `out`; returns the total length. */
static size_t der_wrap(uint8_t tag, const uint8_t *content, size_t len, uint8_t *out)
{
    size_t o = 0;
    out[o++] = tag;
    if (len < 0x80) {
        out[o++] = (uint8_t)len;
    } else if (len < 0x100) {
        out[o++] = 0x81;
        out[o++] = (uint8_t)len;
    } else {
        out[o++] = 0x82;
        out[o++] = (uint8_t)(len >> 8);
        out[o++] = (uint8_t)len;
    }
    memmove(out + o, content, len);
    return o + len;
}

size_t x509_make_csr(const char *cn, const uint8_t priv[32], const uint8_t pub[65],
                     uint8_t *out, size_t cap)
{
    size_t cn_len = strlen(cn);
    if (cn_len > 64 || cap < 512) {
        return 0;
    }
    uint8_t a[160], b[160], name[200], spki[120], cri[400], tmp[400];
    size_t n;

    /* Name: SEQ { SET { SEQ { OID CN, UTF8String } } } */
    n = der_wrap(0x06, OID_CN, sizeof(OID_CN), a);
    n += der_wrap(0x0C, (const uint8_t *)cn, cn_len, a + n);
    n = der_wrap(0x30, a, n, b);
    n = der_wrap(0x31, b, n, a);
    size_t name_len = der_wrap(0x30, a, n, name);

    /* SubjectPublicKeyInfo */
    n = der_wrap(0x06, OID_EC_PUBKEY, sizeof(OID_EC_PUBKEY), a);
    n += der_wrap(0x06, OID_P256, sizeof(OID_P256), a + n);
    size_t alg_len = der_wrap(0x30, a, n, b);
    a[0] = 0x00;
    memcpy(a + 1, pub, 65);
    alg_len += der_wrap(0x03, a, 66, b + alg_len);
    size_t spki_len = der_wrap(0x30, b, alg_len, spki);

    /* CertificationRequestInfo: SEQ { INTEGER 0, name, spki, [0] {} } */
    static const uint8_t version[] = { 0x02, 0x01, 0x00 };
    static const uint8_t attrs[] = { 0xA0, 0x00 };
    n = 0;
    memcpy(tmp + n, version, sizeof(version));
    n += sizeof(version);
    memcpy(tmp + n, name, name_len);
    n += name_len;
    memcpy(tmp + n, spki, spki_len);
    n += spki_len;
    memcpy(tmp + n, attrs, sizeof(attrs));
    n += sizeof(attrs);
    size_t cri_len = der_wrap(0x30, tmp, n, cri);

    /* signature over the CRI */
    uint8_t hash[32], r[32], s[32], sig[80];
    dc_sha256(cri, cri_len, hash);
    if (dc_p256_sign(priv, hash, r, s) != 0) {
        return 0;
    }
    sig[0] = 0x00;
    size_t sig_len = 1 + x509_ecdsa_sig_encode(r, s, sig + 1, sizeof(sig) - 1);

    n = 0;
    memcpy(tmp + n, cri, cri_len);
    n += cri_len;
    size_t alg2 = der_wrap(0x06, OID_ECDSA_SHA256, sizeof(OID_ECDSA_SHA256), a);
    n += der_wrap(0x30, a, alg2, tmp + n);
    n += der_wrap(0x03, sig, sig_len, tmp + n);
    if (n + 4 > cap) {
        return 0;
    }
    return der_wrap(0x30, tmp, n, out);
}

/* --- signed renewal request, version 1 -------- */

size_t x509_renewal_envelope(const char *label, uint64_t now_s, const uint8_t *cert, size_t cert_len,
                             const uint8_t *csr, size_t csr_len, const uint8_t key[32],
                             uint8_t *out, size_t cap)
{
    if (!cert_len || !csr_len || cert_len > 0xFFFF || csr_len > 0xFFFF) {
        return 0;
    }
    size_t n = 1 + 8 + 2 + cert_len + 2 + csr_len;      /* what is signed, after the label */
    if (cap < n + 2 + X509_SIG_DER_MAX) {
        return 0;
    }
    out[0] = 0x01;
    for (int i = 0; i < 8; i++) {
        out[1 + i] = (uint8_t)(now_s >> (56 - 8 * i));
    }
    out[9] = (uint8_t)(cert_len >> 8);
    out[10] = (uint8_t)cert_len;
    memcpy(out + 11, cert, cert_len);
    size_t o = 11 + cert_len;
    out[o] = (uint8_t)(csr_len >> 8);
    out[o + 1] = (uint8_t)csr_len;
    memcpy(out + o + 2, csr, csr_len);

    dc_sha256_t h;
    uint8_t hash[32], r[32], s[32];
    dc_sha256_init(&h);
    dc_sha256_update(&h, label, strlen(label));      /* not sent, no length */
    dc_sha256_update(&h, out, n);
    dc_sha256_final(&h, hash);
    if (dc_p256_sign(key, hash, r, s) != 0) {
        return 0;
    }
    size_t sl = x509_ecdsa_sig_encode(r, s, out + n + 2, cap - n - 2);
    if (!sl) {
        return 0;
    }
    out[n] = (uint8_t)(sl >> 8);
    out[n + 1] = (uint8_t)sl;
    return n + 2 + sl;
}
