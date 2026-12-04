/* The doorbell's time from its servers (components/net/time_rules.c) and
 * the certificate check against a floor (components/tls13/x509.c): the
 * rules agreed with the relay network, case by case. */
#include <stdio.h>
#include <string.h>
#include "time_rules.h"
#include "tls13_x509.h"

static int checks, failed;

#define CHECK(cond, ...) do { checks++; if (!(cond)) { failed++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                              printf(__VA_ARGS__); printf("\n"); } } while (0)

#define BUILD   1764547200000LL               /* 2025-12-01, the build time as floor */
#define T0      1796380000000LL               /* the servers' time in the cases */
#define RELAY   "test.core-relay.relay-net"
#define RELAY2  "c2.core-relay.relay-net"
#define DIR     "d1.director.relay-net"

static void start(time_rules_t *t) { tr_init(t, BUILD); }

static void before_any_time(void)
{
    time_rules_t t;
    start(&t);
    bool floor_only = false;
    CHECK(!t.set && !t.agreed, "nothing set at start");
    CHECK(tr_now_ms(&t, 5000) == BUILD, "the clock is the floor before any time");
    CHECK(tr_check_ms(&t, 5000, &floor_only) == BUILD && floor_only, "checks against the floor");
}

static void one_source_sets_the_clock_only(void)
{
    time_rules_t t;
    start(&t);
    bool floor_only = false;
    int r = tr_offer(&t, RELAY, T0, 1000);
    CHECK(r == 0, "one source: nothing agreed (%d)", r);
    CHECK(t.set && !t.agreed, "set, not agreed");
    CHECK(tr_now_ms(&t, 3000) == T0 + 2000, "the clock runs on from the time set");
    CHECK(tr_check_ms(&t, 3000, &floor_only) == BUILD && floor_only, "still checks against the floor");
    CHECK(t.floor_ms == BUILD, "the floor stays");
}

static void the_same_source_twice_is_not_two(void)
{
    time_rules_t t;
    start(&t);
    tr_offer(&t, RELAY, T0, 1000);
    int r = tr_offer(&t, RELAY, T0 + 5000, 6000);   /* the IPv6 session at the same relay */
    CHECK(r == 0 && !t.agreed, "one relay twice agrees with nothing (%d)", r);
    CHECK(t.floor_ms == BUILD, "the floor stays");
}

static void director_then_relay_agree(void)
{
    time_rules_t t;
    start(&t);
    bool floor_only = true;
    tr_offer(&t, DIR, T0, 1000);
    int r = tr_offer(&t, RELAY, T0 + 2000 + 300, 3000);   /* 300 ms apart: agrees */
    CHECK(r == (TR_FLOOR_RAISED | TR_NOW_AGREED), "director and relay agree (%d)", r);
    CHECK(t.agreed, "agreed");
    CHECK(t.floor_ms == T0 + 2300, "the floor is the agreed time");
    CHECK(tr_check_ms(&t, 4000, &floor_only) == T0 + 3300 && !floor_only, "checks against the clock now");
}

static void two_relays_agree(void)
{
    time_rules_t t;
    start(&t);
    tr_offer(&t, RELAY, T0, 1000);
    int r = tr_offer(&t, RELAY2, T0 + 60000 - 4000, 61000);   /* 4 s apart after a minute */
    CHECK(r & TR_NOW_AGREED, "two relays within 5 s agree (%d)", r);
}

static void too_far_apart_does_not_agree(void)
{
    time_rules_t t;
    start(&t);
    tr_offer(&t, DIR, T0, 1000);
    int r = tr_offer(&t, RELAY, T0 + 2000 + 6000, 3000);   /* 6 s apart */
    CHECK(r == 0 && !t.agreed, "6 s apart: not agreed (%d)", r);
    CHECK(tr_now_ms(&t, 3000) == T0 + 8000, "the clock takes the newest time");
    CHECK(t.floor_ms == BUILD, "the floor stays");
    /* A third source agreeing with the newest agrees. */
    r = tr_offer(&t, RELAY2, T0 + 9000, 4000);
    CHECK(r & TR_NOW_AGREED, "a third source agreeing with the newest (%d)", r);
}

static void drift_widens_the_window(void)
{
    time_rules_t t;
    start(&t);
    tr_offer(&t, RELAY, T0, 0);
    /* 10 days later: 5 s + 50 ppm of 10 days (43.2 s) */
    int64_t later = 10LL * 86400 * 1000;
    int r = tr_offer(&t, RELAY2, T0 + later + 48000, later);
    CHECK(r & TR_NOW_AGREED, "48 s after 10 days agrees (%d)", r);
    start(&t);
    tr_offer(&t, RELAY, T0, 0);
    r = tr_offer(&t, RELAY2, T0 + later + 49000, later);
    CHECK(!(r & TR_NOW_AGREED), "49 s after 10 days does not (%d)", r);
}

static void own_clock_is_a_source_once_agreed(void)
{
    time_rules_t t;
    start(&t);
    tr_offer(&t, DIR, T0, 1000);
    tr_offer(&t, RELAY, T0 + 1000, 2000);              /* agreed */
    /* An hour later the same relay again: agrees with the running clock. */
    int r = tr_offer(&t, RELAY, T0 + 3601000 + 200, 3602000);
    CHECK(r == TR_FLOOR_RAISED && t.agreed, "the running clock and one relay agree (%d)", r);
    CHECK(t.floor_ms == T0 + 3601200, "the floor follows");
}

static void an_agreed_clock_told_otherwise(void)
{
    time_rules_t t;
    start(&t);
    bool floor_only = false;
    tr_offer(&t, DIR, T0, 1000);
    tr_offer(&t, RELAY, T0 + 1000, 2000);              /* agreed, floor T0 + 1000 */
    /* A relay a month ahead: the clock takes it, but it is not agreed. */
    int64_t month = 30LL * 86400 * 1000;
    int r = tr_offer(&t, RELAY2, T0 + 2000 + month, 3000);
    CHECK(r == TR_DISAGREED, "disagrees (%d)", r);
    CHECK(!t.agreed && tr_now_ms(&t, 3000) == T0 + 2000 + month, "the clock takes it, not agreed");
    CHECK(t.floor_ms == T0 + 1000, "the floor stays at the agreed time");
    CHECK(tr_check_ms(&t, 3000, &floor_only) == T0 + 1000 && floor_only, "checks against the floor again");
    /* The good relay again: agrees with neither the clock nor... the
     * month-ahead one; but with the director's time it would. */
    r = tr_offer(&t, RELAY, T0 + 4000, 5000);
    CHECK(!(r & TR_NOW_AGREED), "one good source alone does not agree (%d)", r);
    r = tr_offer(&t, DIR, T0 + 5000, 6000);
    CHECK(r & TR_NOW_AGREED, "a second good source does (%d)", r);
    CHECK(t.floor_ms == T0 + 5000, "the floor rises to it");
}

static void the_floor_never_falls(void)
{
    time_rules_t t;
    tr_init(&t, T0);
    tr_offer(&t, DIR, T0 - 86400000, 1000);            /* both a day behind the floor */
    int r = tr_offer(&t, RELAY, T0 - 86400000 + 1000, 2000);
    CHECK(r == TR_NOW_AGREED, "agreed, but the floor is higher (%d)", r);
    CHECK(t.floor_ms == T0, "the floor stays where it was");
}

static void long_names(void)
{
    time_rules_t t;
    start(&t);
    char a[200], b[200];
    memset(a, 'a', sizeof(a) - 1); a[sizeof(a) - 1] = 0;
    memcpy(b, a, sizeof(b));
    b[150] = 'b';                                      /* differs past the kept length */
    tr_offer(&t, a, T0, 1000);
    int r = tr_offer(&t, b, T0 + 1000, 2000);
    CHECK(r == 0, "names that differ only past the kept length are one source (%d)", r);
}

static void certificate_check(void)
{
    x509_cert_t c;
    memset(&c, 0, sizeof(c));
    c.not_before = 1000;
    c.not_after = 2000;
    CHECK(x509_valid_at(&c, 1500, false), "inside");
    CHECK(!x509_valid_at(&c, 999, false), "before its start");
    CHECK(!x509_valid_at(&c, 2001, false), "after its end");
    CHECK(x509_valid_at(&c, 2000, false) && x509_valid_at(&c, 1000, false), "both ends included");
    CHECK(x509_valid_at(&c, 500, true), "against a floor: its start is not checked");
    CHECK(x509_valid_at(&c, 2000, true), "a floor at its end");
    CHECK(!x509_valid_at(&c, 2001, true), "a floor past its end");
}

int main(void)
{
    before_any_time();
    one_source_sets_the_clock_only();
    the_same_source_twice_is_not_two();
    director_then_relay_agree();
    two_relays_agree();
    too_far_apart_does_not_agree();
    drift_widens_the_window();
    own_clock_is_a_source_once_agreed();
    an_agreed_clock_told_otherwise();
    the_floor_never_falls();
    long_names();
    certificate_check();
    printf("time: %d checks, %d failed\n", checks, failed);
    return failed != 0;
}
