/*
 * The NAT probe's messages and the search for the NAT's timeout
 * (qc_probe.h).
 */
#include "qc_probe.h"

#define VARINT_MAX ((1ULL << 62) - 1)

static size_t put(uint8_t *p, uint64_t v)
{
    if (v > VARINT_MAX) v = VARINT_MAX;
    if (v < 0x40) {
        p[0] = (uint8_t)v;
        return 1;
    }
    size_t n = v < 0x4000 ? 2 : v < 0x40000000 ? 4 : 8;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
    p[0] |= (uint8_t)((n == 2 ? 1 : n == 4 ? 2 : 3) << 6);
    return n;
}

static size_t get(const uint8_t *p, size_t len, uint64_t *v)
{
    if (!len) return 0;
    size_t n = (size_t)1 << (p[0] >> 6);
    if (n > len) return 0;
    uint64_t x = p[0] & 0x3f;
    for (size_t i = 1; i < n; i++) x = (x << 8) | p[i];
    *v = x;
    return n;
}

size_t qc_probe_encode(uint8_t out[QC_PROBE_MAX], uint64_t seq, uint64_t delay_ms)
{
    size_t n = put(out, seq);
    return n + put(out + n, delay_ms);
}

bool qc_probe_decode(const uint8_t *d, size_t n, uint64_t *seq, uint64_t *delay_ms)
{
    size_t a = get(d, n, seq);
    if (!a) return false;
    size_t b = get(d + a, n - a, delay_ms);
    return b && a + b == n;
}

void qc_ka_search_start(qc_ka_search_t *s, uint32_t first_ms, uint32_t kept_ms, uint32_t top_ms,
                        uint32_t resolution_ms)
{
    if (first_ms > top_ms) first_ms = top_ms;
    *s = (qc_ka_search_t){ .delay_ms = first_ms, .good_ms = kept_ms, .top_ms = top_ms,
                           .resolution_ms = resolution_ms ? resolution_ms : 1 };
    if (kept_ms) s->delay_ms = kept_ms >= top_ms ? 0 : kept_ms > top_ms / 2 ? top_ms : 2 * kept_ms;
}

void qc_ka_search_result(qc_ka_search_t *s, bool pong)
{
    if (!s->delay_ms) return;
    s->tries++;
    if (!pong && !s->again) {
        s->again = true;                     /* once more at this delay */
        return;
    }
    s->again = false;
    if (pong) {
        if (s->delay_ms > s->good_ms) s->good_ms = s->delay_ms;
    } else {
        s->lost_ms = s->delay_ms;            /* always below the one lost before */
    }
    if (!s->lost_ms) {                       /* up, while pongs come */
        if (s->delay_ms >= s->top_ms) {
            s->delay_ms = 0;                 /* it keeps the longest we ask for */
            return;
        }
        s->delay_ms = s->delay_ms > s->top_ms / 2 ? s->top_ms : 2 * s->delay_ms;
        return;
    }
    uint32_t half = (s->lost_ms - s->good_ms) / 2;
    s->delay_ms = half < s->resolution_ms ? 0 : s->good_ms + half;
}
