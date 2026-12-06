/*
 * The NAT probe's messages and the search for the NAT's timeout
 * (components/quic/qc_probe.c).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "qc_probe.h"

static int fails, checks;

#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

static void messages(void)
{
    uint8_t b[QC_PROBE_MAX + 1];         /* and one byte after, to be refused */
    /* The relays' example: sequence 7, delay 90,000 ms. */
    static const uint8_t ex[] = { 0x07, 0x80, 0x01, 0x5f, 0x90 };
    size_t n = qc_probe_encode(b, 7, 90000);
    CHECK(n == sizeof(ex) && !memcmp(b, ex, n), "sequence 7, 90,000 ms: %zu bytes", n);

    static const uint64_t v[] = { 0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824, (1ULL << 62) - 1 };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        for (size_t j = 0; j < sizeof(v) / sizeof(v[0]); j++) {
            uint64_t s, d;
            n = qc_probe_encode(b, v[i], v[j]);
            CHECK(qc_probe_decode(b, n, &s, &d) && s == v[i] && d == v[j], "round trip %llu %llu",
                  (unsigned long long)v[i], (unsigned long long)v[j]);
            CHECK(!qc_probe_decode(b, n - 1, &s, &d), "one byte short is refused");
            b[n] = 0;
            CHECK(!qc_probe_decode(b, n + 1, &s, &d), "a byte after is refused");
        }
    }
    uint64_t s, d;
    CHECK(!qc_probe_decode(b, 0, &s, &d), "nothing is refused");
    static const uint8_t one[] = { 0x07 };
    CHECK(!qc_probe_decode(one, 1, &s, &d), "one integer is refused");
    n = qc_probe_encode(b, ~0ULL, ~0ULL);
    CHECK(qc_probe_decode(b, n, &s, &d) && s == (1ULL << 62) - 1 && d == s, "too large is sent as the largest");
}

/* A NAT that keeps a mapping `nat_ms` without traffic; `lose` loses that
 * one try's pong (1-based), whatever the delay. First 120 s, top 300 s, as
 * the doorbell asks; `kept_ms` a delay learned before. */
static uint32_t search_from(uint32_t kept_ms, uint32_t nat_ms, int lose, int *tries, uint32_t *trail, int cap)
{
    qc_ka_search_t s;
    qc_ka_search_start(&s, 120000, kept_ms, 300000, 5000);
    int n = 0;
    while (!qc_ka_search_done(&s) && n < 100) {
        if (n < cap) trail[n] = s.delay_ms;
        n++;
        qc_ka_search_result(&s, s.delay_ms <= nat_ms && n != lose);
    }
    *tries = n;
    return s.good_ms;
}

static uint32_t search(uint32_t nat_ms, int lose, int *tries, uint32_t *trail, int cap)
{
    return search_from(0, nat_ms, lose, tries, trail, cap);
}

static void searches(void)
{
    uint32_t t[32];
    int n;
    /* A NAT that keeps 300 s or more: 120, 240, 300, all kept. */
    static const uint32_t up[] = { 120000, 240000, 300000 };
    CHECK(search(400000, 0, &n, t, 32) == 300000 && n == 3 && !memcmp(t, up, sizeof(up)),
          "a long NAT: 3 tries, 300 s");
    /* Under 120 s as before the top was raised: 120 lost, 60 kept, then 90, 75, 82.5. */
    uint32_t good = search(82000, 0, &n, t, 32);
    CHECK(good == 75000, "NAT 82 s: learned %u ms", (unsigned)good);
    static const uint32_t want[] = { 120000, 120000, 60000, 90000, 90000, 75000, 82500, 82500 };
    CHECK(n == 8 && !memcmp(t, want, sizeof(want)), "NAT 82 s: %d tries", n);
    /* Above it: 120 and 240 kept, 300 lost, then 270, 285, 277.5. */
    good = search(280000, 0, &n, t, 32);
    static const uint32_t want2[] = { 120000, 240000, 300000, 300000, 270000, 285000, 285000, 277500 };
    CHECK(good == 277500 && n == 8 && !memcmp(t, want2, sizeof(want2)), "NAT 280 s: learned %u ms, %d tries",
          (unsigned)good, n);
    /* Every NAT from 1 s to 330 s: the result never above the NAT, and
     * within one resolution step (5 s) and a half of it, or 300 s. */
    int most = 0;
    for (uint32_t nat = 1000; nat <= 330000; nat += 500) {
        good = search(nat, 0, &n, t, 32);
        CHECK(good <= nat, "NAT %u: learned %u, above it", (unsigned)nat, (unsigned)good);
        uint32_t low = nat >= 300000 ? 300000 : nat > 7500 ? nat - 7500 : 0;
        CHECK(good >= low, "NAT %u: learned %u, too short", (unsigned)nat, (unsigned)good);
        if (n > most) most = n;
    }
    CHECK(most <= 14, "at most %d tries", most);
    /* A NAT shorter than the finest step: nothing learned. */
    CHECK(search(2000, 0, &n, t, 32) == 0, "NAT 2 s: nothing learned");
    /* One lost pong does not count: the same result as without it. */
    for (int lose = 1; lose <= 8; lose++) {
        good = search(82000, lose, &n, t, 32);
        CHECK(good == 75000, "NAT 82 s, try %d lost: learned %u", lose, (unsigned)good);
        good = search(280000, lose, &n, t, 32);
        CHECK(good == 277500, "NAT 280 s, try %d lost: learned %u", lose, (unsigned)good);
    }
    /* From 120 s learned before (under the old top): 240 first; 120 is
     * not tried again. */
    good = search_from(120000, 400000, 0, &n, t, 32);
    CHECK(good == 300000 && n == 2 && t[0] == 240000 && t[1] == 300000, "kept 120, NAT 400: %u, %d tries",
          (unsigned)good, n);
    good = search_from(120000, 200000, 0, &n, t, 32);
    CHECK(good == 195000 && t[0] == 240000, "kept 120, NAT 200: learned %u", (unsigned)good);
    for (uint32_t nat = 120000; nat <= 330000; nat += 500) {
        good = search_from(120000, nat, 0, &n, t, 32);
        uint32_t low = nat >= 300000 ? 300000 : nat - 7500;
        CHECK(good <= nat && good >= low, "kept 120, NAT %u: learned %u", (unsigned)nat, (unsigned)good);
    }
    /* Kept 200: 300 next, the top. Kept at the top or above: done at once. */
    good = search_from(200000, 400000, 0, &n, t, 32);
    CHECK(good == 300000 && n == 1 && t[0] == 300000, "kept 200: %u, %d tries", (unsigned)good, n);
    good = search_from(300000, 400000, 0, &n, t, 32);
    CHECK(good == 300000 && n == 0, "kept 300: done, %d tries", n);
    /* A done search takes no more results. */
    qc_ka_search_t s;
    qc_ka_search_start(&s, 120000, 0, 120000, 5000);
    qc_ka_search_result(&s, true);
    qc_ka_search_result(&s, false);
    CHECK(qc_ka_search_done(&s) && s.good_ms == 120000 && s.tries == 1, "done stays done");
    /* A first delay above the top starts at the top. */
    qc_ka_search_start(&s, 400000, 0, 300000, 5000);
    CHECK(s.delay_ms == 300000, "first delay %u", (unsigned)s.delay_ms);
}

int main(void)
{
    messages();
    searches();
    printf("probe: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
