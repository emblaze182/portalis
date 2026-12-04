/* The director's answer and the list of directors (main/dir_answer.c),
 * read as the relay network writes them, and what is left out. */
#include <stdio.h>
#include <string.h>
#include "dir_answer.h"

static int checks, failed;

#define CHECK(cond, ...) do { checks++; if (!(cond)) { failed++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                              printf(__VA_ARGS__); printf("\n"); } } while (0)

#define NET "relay-net"

/* The example of the relay network's own description of the director. */
static const char ANSWER[] =
    "{\"version\":1,\"valid_for\":3600,"
    "\"first\":{\"address\":\"203.0.113.10:17443\",\"address6\":\"[2001:db8::a]:17443\","
    "\"name\":\"c1.core-relay.relay-net\",\"core\":2},"
    "\"second\":{\"address\":\"203.0.113.11:17443\",\"name\":\"c2.core-relay.relay-net\"},"
    "\"third\":{\"address6\":\"[2001:db8::c]:17444\",\"name\":\"k1.relay.relay-net\"},"
    "\"failover\":[{\"address\":\"198.51.100.1:17443\",\"name\":\"f1.core-relay.relay-net\"},"
    "{\"address\":\"198.51.100.2:17443\",\"name\":\"f2.core-relay.relay-net\"}],"
    "\"enroll\":{\"address\":\"198.51.100.50:17443\",\"name\":\"e1.enroll.relay-net\"},"
    "\"directors\":[{\"address\":\"203.0.113.2:17443\",\"name\":\"d1.director.relay-net\"},"
    "{\"address6\":\"[2001:db8::3]:17443\",\"name\":\"d2.director.relay-net\"}],"
    "\"time\":1764590400123}";

static bool parse(const char *json, dir_answer_t *a)
{
    return dir_parse_answer(json, strlen(json), NET, a);
}

static void full_answer(void)
{
    dir_answer_t a;
    CHECK(parse(ANSWER, &a), "the example reads");
    CHECK(a.n_relays == 5, "five relays: %d", a.n_relays);
    CHECK(!strcmp(a.relays[0].name, "c1.core-relay.relay-net") && !strcmp(a.relays[0].addr4, "203.0.113.10") &&
          a.relays[0].port4 == 17443 && !strcmp(a.relays[0].addr6, "2001:db8::a") && a.relays[0].port6 == 17443 &&
          a.relays[0].core == 2, "first, both addresses and its core");
    CHECK(a.relays[1].core == -1 && !a.relays[1].addr6[0], "second: IPv4 only, any core");
    CHECK(!strcmp(a.relays[2].name, "k1.relay.relay-net") && !a.relays[2].addr4[0] && a.relays[2].port6 == 17444,
          "third: a relay with relays below, IPv6 only, its own port");
    CHECK(!strcmp(a.relays[3].name, "f1.core-relay.relay-net") && !strcmp(a.relays[4].name, "f2.core-relay.relay-net"),
          "the failovers last, in order");
    CHECK(a.has_enroll && !strcmp(a.enroll.name, "e1.enroll.relay-net"), "the enrollment service");
    CHECK(a.n_directors == 2 && !strcmp(a.directors[1].addr6, "2001:db8::3"), "two directors");
    CHECK(a.valid_for_s == 3600, "held an hour");
    CHECK(a.has_time && a.time_ms == 1764590400123LL, "the time, to the millisecond");
}

static void minimal_answer(void)
{
    dir_answer_t a;
    CHECK(parse("{\"version\":1,\"first\":{\"address\":\"192.0.2.1:17443\",\"name\":\"c.core-relay.relay-net\"}}", &a),
          "one relay is an answer");
    CHECK(a.n_relays == 1 && !a.has_time && !a.has_enroll && a.n_directors == 0 && a.valid_for_s == 0,
          "no time, enrollment, directors or holding");
}

static void not_answers(void)
{
    dir_answer_t a;
    CHECK(!parse("", &a), "empty");
    CHECK(!parse("[]", &a), "not an object");
    CHECK(!parse("{\"version\":1", &a), "cut short");
    CHECK(!parse("{\"first\":{\"address\":\"192.0.2.1:17443\",\"name\":\"c.core-relay.relay-net\"}}", &a), "no version");
    CHECK(!parse("{\"version\":2,\"first\":{\"address\":\"192.0.2.1:17443\",\"name\":\"c.core-relay.relay-net\"}}", &a),
          "another version");
    CHECK(!parse("{\"version\":1,\"directors\":[]}", &a), "no relay");
}

static void relays_left_out(void)
{
    dir_answer_t a;
    /* wrong role, other network, bad addresses: only the good one stays */
    CHECK(parse("{\"version\":1,"
                "\"first\":{\"address\":\"192.0.2.1:17443\",\"name\":\"d1.director.relay-net\"},"
                "\"second\":{\"address\":\"192.0.2.2:17443\",\"name\":\"c.core-relay.other-net\"},"
                "\"third\":{\"address\":\"192.0.2.3\",\"address6\":\"2001:db8::3:17443\",\"name\":\"c3.core-relay.relay-net\"},"
                "\"failover\":[{\"address\":\"192.0.2.4:17443\",\"name\":\"C4.core-relay.relay-net\"},"
                "{\"address\":\"192.0.2.5:17443\",\"name\":\"c5.core-relay.relay-net\",\"core\":255},"
                "{\"address\":\"192.0.2.6:17443\",\"name\":\"c5.core-relay.relay-net\"}]}", &a),
          "an answer with one usable relay");
    CHECK(a.n_relays == 1 && !strcmp(a.relays[0].name, "c5.core-relay.relay-net") && a.relays[0].core == -1 &&
          !strcmp(a.relays[0].addr4, "192.0.2.5"), "c5 once, its core out of range: any: %d", a.n_relays);
}

static void addresses(void)
{
    static const struct { const char *a; bool ok; } v4[] = {
        { "192.0.2.1:1", true }, { "255.255.255.255:65535", true }, { "192.0.2.1:0", false },
        { "192.0.2.1:65536", false }, { "192.0.2.256:17443", false }, { "192.0.2:17443", false },
        { "192.0.2.1.5:17443", false }, { "010.0.2.1:17443", false }, { "0.0.0.0:17443", true },
        { "192.0.2.1:", false }, { ":17443", false }, { "a.b.c.d:17443", false }, { "192.0.2.1:17a", false },
    };
    for (size_t i = 0; i < sizeof(v4) / sizeof(v4[0]); i++) {
        char json[256];
        snprintf(json, sizeof(json), "{\"version\":1,\"first\":{\"address\":\"%s\",\"name\":\"c.core-relay.relay-net\"}}",
                 v4[i].a);
        dir_answer_t a;
        CHECK(parse(json, &a) == v4[i].ok, "IPv4 %s", v4[i].a);
    }
    static const struct { const char *a; bool ok; } v6[] = {
        { "[::1]:17443", true }, { "[2001:db8::ffff:192.0.2.1]:17443", true }, { "[2001:db8::1]", false },
        { "2001:db8::1:17443", false }, { "[]:17443", false }, { "[2001:db8::1%eth0]:17443", false },
        { "[12345]:17443", false }, { "[2001:db8::1]17443", false },
        { "[0000:0000:0000:0000:0000:ffff:255.255.255.255]:17443", true },
        { "[0000:0000:0000:0000:0000:0000:ffff:255.255.255.255]:17443", false },
    };
    for (size_t i = 0; i < sizeof(v6) / sizeof(v6[0]); i++) {
        char json[256];
        snprintf(json, sizeof(json), "{\"version\":1,\"first\":{\"address6\":\"%s\",\"name\":\"c.core-relay.relay-net\"}}",
                 v6[i].a);
        dir_answer_t a;
        CHECK(parse(json, &a) == v6[i].ok, "IPv6 %s", v6[i].a);
    }
}

static void names(void)
{
    static const struct { const char *n; bool ok; } t[] = {
        { "c1.core-relay.relay-net", true }, { "c-1.core-relay.relay-net", true }, { ".core-relay.relay-net", false },
        { "c1.core-relay.relay-netx", false }, { "c1.core-relayx.relay-net", false }, { "a.b.core-relay.relay-net", false },
        { "c1.core-relay.relay-net.", false }, { "core-relay.relay-net", false }, { "", false },
        { "c_1.core-relay.relay-net", false },
        { "c12345678901234567890123456789012345678901.core-relay.relay-net", true },   /* 63 characters */
        { "c123456789012345678901234567890123456789012.core-relay.relay-net", false }, /* 64 */
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        char json[256];
        snprintf(json, sizeof(json), "{\"version\":1,\"first\":{\"address\":\"192.0.2.1:17443\",\"name\":\"%s\"}}", t[i].n);
        dir_answer_t a;
        CHECK(parse(json, &a) == t[i].ok, "name %s", t[i].n);
    }
}

static void holding_and_time(void)
{
    dir_answer_t a;
    const char *rel = "\"first\":{\"address\":\"192.0.2.1:17443\",\"name\":\"c.core-relay.relay-net\"}";
    char json[256];
    snprintf(json, sizeof(json), "{\"version\":1,%s,\"valid_for\":1e12,\"time\":-5}", rel);
    CHECK(parse(json, &a) && a.valid_for_s == DIR_VALID_MAX_S && !a.has_time, "a day at most; no time below 0");
    snprintf(json, sizeof(json), "{\"version\":1,%s,\"valid_for\":\"3600\",\"time\":\"1764590400123\"}", rel);
    CHECK(parse(json, &a) && a.valid_for_s == 0 && !a.has_time, "numbers only");
    snprintf(json, sizeof(json), "{\"version\":1,%s,\"valid_for\":-1,\"time\":1e300}", rel);
    CHECK(parse(json, &a) && a.valid_for_s == 0 && !a.has_time, "none below 0, no time out of range");
}

static void director_lists(void)
{
    dir_place_t l[DIR_MAX_DIRECTORS];
    const char *two = "{\"directors\":[{\"address\":\"203.0.113.2:17443\",\"name\":\"d1.director.relay-net\"},"
                      "{\"address6\":\"[2001:db8::3]:17443\",\"address\":\"203.0.113.3:17443\",\"name\":\"d2.director.relay-net\"}]}";
    CHECK(dir_parse_directors(two, strlen(two), NET, l, DIR_MAX_DIRECTORS) == 2, "two");
    CHECK(dir_parse_directors(two, strlen(two), NET, l, 1) == 1, "up to the room given");
    const char *empty = "{\"directors\":[]}";
    CHECK(dir_parse_directors(empty, strlen(empty), NET, l, DIR_MAX_DIRECTORS) == 0, "an empty list is a list");
    CHECK(dir_parse_directors("{}", 2, NET, l, DIR_MAX_DIRECTORS) == -1, "no list");
    CHECK(dir_parse_directors("{\"directors\":{}}", 16, NET, l, DIR_MAX_DIRECTORS) == -1, "not an array");
    const char *relay = "{\"directors\":[{\"address\":\"203.0.113.2:17443\",\"name\":\"c1.core-relay.relay-net\"}]}";
    CHECK(dir_parse_directors(relay, strlen(relay), NET, l, DIR_MAX_DIRECTORS) == 0, "a relay is no director");

    /* a director's "core" means nothing: not kept, so it reads back the same */
    const char *cored = "{\"directors\":[{\"address\":\"203.0.113.2:17443\",\"name\":\"d1.director.relay-net\",\"core\":1}]}";
    CHECK(dir_parse_directors(cored, strlen(cored), NET, l, DIR_MAX_DIRECTORS) == 1 && l[0].core == -1,
          "a director's core is dropped");

    /* an address that does not read leaves neither address nor port */
    const char *bad4 = "{\"directors\":[{\"address\":\"203,0.113.2:17443\",\"address6\":\"[2001:db8::2]:17443\",\"name\":\"d1.director.relay-net\"}]}";
    CHECK(dir_parse_directors(bad4, strlen(bad4), NET, l, DIR_MAX_DIRECTORS) == 1 && !l[0].addr4[0] && l[0].port4 == 0 &&
          l[0].port6 == 17443, "a bad IPv4 address: no port either");

    /* written and read back the same */
    int n = dir_parse_directors(two, strlen(two), NET, l, DIR_MAX_DIRECTORS);
    char out[600];
    size_t len = dir_format_directors(l, n, out, sizeof(out));
    dir_place_t back[DIR_MAX_DIRECTORS];
    CHECK(len > 0 && dir_parse_directors(out, len, NET, back, DIR_MAX_DIRECTORS) == 2 &&
          !memcmp(back, l, 2 * sizeof(dir_place_t)), "round trip: %s", out);
    CHECK(dir_format_directors(l, n, out, 20) == 0, "too small: nothing");
    CHECK(dir_format_directors(l, 0, out, sizeof(out)) == strlen("{\"directors\":[]}") &&
          !strcmp(out, "{\"directors\":[]}"), "an empty list written");

    /* a full list at its longest fits the size the doorbell keeps */
    dir_place_t big[DIR_MAX_DIRECTORS];
    for (int i = 0; i < DIR_MAX_DIRECTORS; i++) {
        memset(&big[i], 0, sizeof(big[i]));
        snprintf(big[i].name, sizeof(big[i].name), "d%038d.director.relay-net", i);
        strcpy(big[i].addr4, "255.255.255.255");
        strcpy(big[i].addr6, "0000:0000:0000:0000:0000:ffff:255.255.255.255");
        big[i].port4 = big[i].port6 = 65535;
        big[i].core = -1;
    }
    char full[1500];
    size_t fl = dir_format_directors(big, DIR_MAX_DIRECTORS, full, sizeof(full));
    CHECK(fl > 0 && dir_parse_directors(full, fl, NET, back, DIR_MAX_DIRECTORS) == DIR_MAX_DIRECTORS,
          "eight of the longest in 1500 bytes: %zu", fl);
}

/* The list as a core relay serves it on `.relay/directors` (daphnis's own
 * example, e141155), and its empty list. */
static void list_from_a_core(void)
{
    const char *core = "{\"directors\":["
        "{\"address\":\"203.0.113.2:17443\",\"address6\":\"[2001:db8::2]:17443\",\"name\":\"d1.director.relay-net\"},"
        "{\"address6\":\"[2001:db8::3]:17443\",\"name\":\"d2.director.relay-net\"}]}";
    dir_place_t l[DIR_MAX_DIRECTORS];
    int n = dir_parse_directors(core, strlen(core), NET, l, DIR_MAX_DIRECTORS);
    CHECK(n == 2, "two from the core: %d", n);
    CHECK(n == 2 && !strcmp(l[0].addr4, "203.0.113.2") && l[0].port4 == 17443 && !strcmp(l[0].addr6, "2001:db8::2") &&
          l[0].port6 == 17443 && !l[1].addr4[0] && l[1].port4 == 0 && !strcmp(l[1].addr6, "2001:db8::3"),
          "both addresses of d1, only IPv6 of d2");
    char out[600];
    size_t len = n == 2 ? dir_format_directors(l, n, out, sizeof(out)) : 0;
    CHECK(len == strlen(core) && !strcmp(out, core), "kept as the core wrote it: %s", len ? out : "");
    CHECK(dir_parse_directors("{\"directors\":[]}", 16, NET, l, DIR_MAX_DIRECTORS) == 0,
          "none left: no director (the saved list stays)");
}

/* A GOAWAY's URI, in the form agreed with the relay network (MoQT's: the
 * address in the authority, the name in n=). */
static void goaway_uris(void)
{
    dir_place_t p;
    char out[300];
    const char *ex6 = "moqt://[2001:db8::2]:17443?n=c2.core-relay.relay-net&c=3";
    CHECK(dir_parse_goaway(ex6, NET, &p) == DIR_GOAWAY_RELAY, "the relay network's IPv6 example reads");
    CHECK(!strcmp(p.name, "c2.core-relay.relay-net") && !strcmp(p.addr6, "2001:db8::2") && p.port6 == 17443 &&
          !p.addr4[0] && p.port4 == 0 && p.core == 3, "its name, address and core");
    size_t n = dir_format_goaway(&p, out, sizeof(out));
    CHECK(n == strlen(ex6) && !strcmp(out, ex6), "written back as the relay wrote it: %s", out);
    const char *ex4 = "moqt://203.0.113.2:17443?n=c2.core-relay.relay-net&c=3";
    CHECK(dir_parse_goaway(ex4, NET, &p) == DIR_GOAWAY_RELAY && !strcmp(p.addr4, "203.0.113.2") &&
          p.port4 == 17443 && !p.addr6[0] && p.core == 3, "the IPv4 example");
    CHECK(dir_format_goaway(&p, out, sizeof(out)) == strlen(ex4) && !strcmp(out, ex4), "written back: %s", out);

    CHECK(dir_parse_goaway("", NET, &p) == DIR_GOAWAY_SAME, "empty: the same relay");
    CHECK(dir_parse_goaway(NULL, NET, &p) == DIR_GOAWAY_SAME, "none: the same relay");
    CHECK(dir_parse_goaway("moqt://203.0.113.5:17444?n=k1.relay.relay-net", NET, &p) == DIR_GOAWAY_RELAY &&
          p.core == -1, "a relay with relays below, any core");
    CHECK(dir_format_goaway(&p, out, sizeof(out)) && !strcmp(out, "moqt://203.0.113.5:17444?n=k1.relay.relay-net"),
          "no c= without a core: %s", out);

    /* not the form: counted as the same relay */
    CHECK(dir_parse_goaway("moqt://203.0.113.2?n=c2.core-relay.relay-net", NET, &p) == DIR_GOAWAY_UNREAD,
          "no port");
    CHECK(dir_parse_goaway("moqt://203.0.113.2:17443", NET, &p) == DIR_GOAWAY_UNREAD, "no name");
    CHECK(dir_parse_goaway("moqt://203.0.113.2:17443?c=3", NET, &p) == DIR_GOAWAY_UNREAD && p.core == -1,
          "a core but no name");
    CHECK(dir_parse_goaway("moqt://c2.core-relay.relay-net?a=[2001:db8::2]:17443&a=203.0.113.2:17443", NET, &p) ==
          DIR_GOAWAY_UNREAD, "the earlier form (a name for host) is not read");
    CHECK(dir_parse_goaway("moqt://2001:db8::2:17443?n=c2.core-relay.relay-net", NET, &p) == DIR_GOAWAY_UNREAD,
          "IPv6 without brackets");
    CHECK(dir_parse_goaway("moqt://203,0.113.2:17443?n=c2.core-relay.relay-net", NET, &p) == DIR_GOAWAY_UNREAD,
          "an address that does not read");
    CHECK(dir_parse_goaway("moqt://203.0.113.2:17443?n=c2.core-relay.other-net", NET, &p) == DIR_GOAWAY_UNREAD,
          "another network");
    CHECK(dir_parse_goaway("moqt://203.0.113.2:17443?n=d1.director.relay-net", NET, &p) == DIR_GOAWAY_UNREAD,
          "a director is no relay");
    CHECK(dir_parse_goaway("https://203.0.113.2:17443?n=c2.core-relay.relay-net", NET, &p) == DIR_GOAWAY_UNREAD,
          "another scheme");

    /* parameters */
    CHECK(dir_parse_goaway("moqt://203.0.113.2:17443?x=1&n=c2.core-relay.relay-net&zz", NET, &p) == DIR_GOAWAY_RELAY,
          "unknown parameters skipped");
    CHECK(dir_parse_goaway("moqt://203.0.113.2:17443?n=bad&n=c2.core-relay.relay-net", NET, &p) == DIR_GOAWAY_RELAY &&
          !strcmp(p.name, "c2.core-relay.relay-net"), "the first name that reads");
    CHECK(dir_parse_goaway("moqt://203.0.113.2:17443?n=c2.core-relay.relay-net&c=255", NET, &p) == DIR_GOAWAY_RELAY &&
          p.core == -1, "core 255: any");
    CHECK(dir_parse_goaway("moqt://203.0.113.2:17443?n=c2.core-relay.relay-net&c=03", NET, &p) == DIR_GOAWAY_RELAY &&
          p.core == -1, "core with a leading zero: any");
    CHECK(dir_parse_goaway("moqt://203.0.113.2:17443?n=c2.core-relay.relay-net&c=0", NET, &p) == DIR_GOAWAY_RELAY &&
          p.core == 0, "core 0");

    /* an answer's relay with both addresses is written with its IPv6 one */
    dir_place_t both = { .core = -1, .port4 = 17443, .port6 = 17443 };
    strcpy(both.name, "c1.core-relay.relay-net");
    strcpy(both.addr4, "203.0.113.10");
    strcpy(both.addr6, "2001:db8::a");
    CHECK(dir_format_goaway(&both, out, sizeof(out)) && !strcmp(out, "moqt://[2001:db8::a]:17443?n=c1.core-relay.relay-net"),
          "IPv6 preferred: %s", out);

    /* the longest the relay network sends fits */
    dir_place_t big = { .core = 254, .port6 = 65535 };
    snprintf(big.name, sizeof(big.name), "c%040d.core-relay.relay-net", 1);
    strcpy(big.addr6, "0000:0000:0000:0000:0000:ffff:255.255.255.255");
    n = dir_format_goaway(&big, out, sizeof(out));
    CHECK(n > 0 && n < 256 && dir_parse_goaway(out, NET, &p) == DIR_GOAWAY_RELAY && !memcmp(&p, &big, sizeof(p)),
          "the longest, %zu bytes, reads back", n);
    CHECK(dir_format_goaway(&big, out, 40) == 0, "too small: nothing");
}

int main(void)
{
    full_answer();
    minimal_answer();
    not_answers();
    relays_left_out();
    addresses();
    names();
    holding_and_time();
    director_lists();
    list_from_a_core();
    goaway_uris();
    printf("director: %d checks, %d failed\n", checks, failed);
    return failed != 0;
}
