/*
 * Shared by the fuzz harnesses: the input is a list of records, each
 * `kind (1 byte), length (2 bytes, big-endian), data`. A cut-off last record
 * takes what is left. The harness decides what a kind means.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    const uint8_t *p;
    size_t len, pos;
} fz_in_t;

static inline bool fz_next(fz_in_t *in, uint8_t *kind, const uint8_t **data, size_t *len)
{
    if (in->pos >= in->len) return false;
    *kind = in->p[in->pos++];
    size_t n = 0;
    if (in->pos + 2 <= in->len) {
        n = (size_t)in->p[in->pos] << 8 | in->p[in->pos + 1];
        in->pos += 2;
    } else {
        in->pos = in->len;
    }
    if (n > in->len - in->pos) n = in->len - in->pos;
    *data = in->p + in->pos;
    *len = n;
    in->pos += n;
    return true;
}

/* FUZZ_VERBOSE=1: the harness says how far an input got (to check seeds). */
static inline bool fz_verbose(void)
{
    static int v = -1;
    if (v < 0) v = getenv("FUZZ_VERBOSE") != NULL;
    return v;
}

/* The test issuer's certificate (DER), made by seeds.py next to the seeds:
 * $FUZZ_CA, else /out/ca.der. */
static inline const uint8_t *fz_ca(size_t *len)
{
    static uint8_t buf[2048];
    static size_t n;
    if (!n) {
        const char *path = getenv("FUZZ_CA");
        FILE *f = fopen(path ? path : "/out/ca.der", "rb");
        if (!f) { fprintf(stderr, "no CA certificate (FUZZ_CA)\n"); abort(); }
        n = fread(buf, 1, sizeof(buf), f);
        fclose(f);
    }
    *len = n;
    return buf;
}

/* What the seeds' server certificate says: the relay the harness connects to. */
#define FZ_SERVER_NAME "relay.fuzz.relay-net"
#define FZ_ALPN        "moqt-18"
/* 2030-01-01 00:00 UTC: inside the seeds' certificates, which are made
 * when the seeds are (valid for 20 years from then). */
#define FZ_NOW_MS      1893456000000LL
