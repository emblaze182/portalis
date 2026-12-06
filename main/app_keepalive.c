/*
 * The session's keep-alive and the NAT probe (app_keepalive.h).
 */
#include <stdio.h>
#include <string.h>
#include "app_keepalive.h"
#include "app_identity.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "lwip/ip_addr.h"
#include "net_if.h"
#include "net_time.h"
#include "nvs.h"
#include "qc_driver.h"
#include "qc_probe.h"
#include "sdkconfig.h"

static const char *TAG = "keepalive";

#define NVS_NS          "keepalive"
#define SEARCH_FIRST_MS 120000                     /* the first delay asked for */
#define SEARCH_TOP_MS   300000                     /* the longest: what a relay grants */
#define OLD_TOP_MS      120000                     /* the longest before 2.7.38 */
#define SEARCH_STEP_MS  5000                       /* finer than this is not tried */
#define PROBE_IDLE_MS   (SEARCH_TOP_MS + 30000)    /* above the longest delay and its way back */
#define KA_MIN_MS       5000
#define KA_MAX_MS       96000                      /* three of them well under a relay's 6 min */
#define NAT_SHORT       1                          /* learned: shorter than the finest delay */
#define START_AFTER_US  (30 * 1000000LL)           /* after the session registered */
#define SETTLE_US       (3 * 1000000LL)            /* after the handshake: its last packets go */
#define PONG_MARGIN_US  (3 * 1000000LL)            /* and twice the round trip */
#define HANDSHAKE_US    (10 * 1000000LL)
#define RETRY_US        (3600 * 1000000LL)         /* after a probe that could not run */
#define MOVE_GAP_US     (600 * 1000000LL)          /* between two moves for a new interval */
#define EXPIRIES        3                          /* in a row: the learned interval is forgotten */

static const app_moqt_identity_t *s_id;

/* The learned NAT timeouts, IPv4 and IPv6, of the network they were
 * learned on; 0 = none. With the top of the search each was learned
 * under: a value at its top is "at least", learned on from there once the
 * top is higher. */
static struct {
    bool read;
    char net[40];
    uint32_t nat_ms[2];
    uint32_t top_ms[2];
} s_learned;

typedef enum { P_OFF, P_CONNECTING, P_SETTLING, P_WAITING } pstate_t;

static struct {
    pstate_t st;
    qc_drv_t *drv;
    qc_driver_config_t cfg;
    uint8_t *key, *cert;                           /* the device's credentials, PSRAM */
    size_t cert_len;
    char addr[48], host[96];
    uint16_t port;
    bool v6;
    qc_ka_search_t search;
    uint64_t seq;
    int64_t at_us;                                 /* in this state since; P_WAITING: the ping went */
    bool pong;
    bool close;                                    /* close it from its next tick */
    bool done;                                     /* the search ended: stop */
    bool check;                                    /* a check of the learned interval, not a search */
    uint32_t check_keep_ms;                        /* the keep-alive it checks */
} s_p;

static volatile bool s_forget;                     /* app_ka_forget() asked */
static volatile bool s_check_due;                  /* a test call passed: check once */
static int64_t s_not_before_us;                    /* no probe before this */
static int64_t s_move_after_us;                    /* no move for an interval before this */
static const qc_conn_t *s_tracked;                 /* the session the counters below belong to */
static int64_t s_registered_us;
static uint32_t s_challenges;
static int s_expiries;
static int64_t s_first_expiry_us;

/* --- what was learned, per network --------------------------------- */

/* The network: its IPv4 gateway and mask. */
static void network(char *out, size_t cap)
{
    esp_netif_ip_info_t ip = { 0 };
    esp_netif_t *n = net_if_netif();
    if (n) esp_netif_get_ip_info(n, &ip);
    snprintf(out, cap, IPSTR "/" IPSTR, IP2STR(&ip.gw), IP2STR(&ip.netmask));
}

static void learned_read(void)
{
    char net[sizeof(s_learned.net)];
    network(net, sizeof(net));
    if (s_learned.read && !strcmp(net, s_learned.net)) return;
    memset(&s_learned, 0, sizeof(s_learned));
    s_learned.read = true;
    snprintf(s_learned.net, sizeof(s_learned.net), "%s", net);
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    char saved[sizeof(s_learned.net)];
    size_t len = sizeof(saved);
    if (nvs_get_str(h, "net", saved, &len) == ESP_OK && !strcmp(saved, net)) {
        nvs_get_u32(h, "nat4", &s_learned.nat_ms[0]);
        nvs_get_u32(h, "nat6", &s_learned.nat_ms[1]);
        nvs_get_u32(h, "top4", &s_learned.top_ms[0]);
        nvs_get_u32(h, "top6", &s_learned.top_ms[1]);
    }
    nvs_close(h);
    for (int f = 0; f < 2; f++)                    /* learned before the top was stored */
        if (s_learned.nat_ms[f] && !s_learned.top_ms[f]) s_learned.top_ms[f] = OLD_TOP_MS;
}

/* Nothing learned for this family, or only "at least" a lower top. */
static bool to_learn(bool v6)
{
    uint32_t nat = s_learned.nat_ms[v6];
    return !nat || (nat >= s_learned.top_ms[v6] && s_learned.top_ms[v6] < SEARCH_TOP_MS);
}

static void learned_write(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_str(h, "net", s_learned.net);
    nvs_set_u32(h, "nat4", s_learned.nat_ms[0]);
    nvs_set_u32(h, "nat6", s_learned.nat_ms[1]);
    nvs_set_u32(h, "top4", s_learned.top_ms[0]);
    nvs_set_u32(h, "top6", s_learned.top_ms[1]);
    nvs_commit(h);
    nvs_close(h);
}

void app_ka_init(const app_moqt_identity_t *id)
{
    s_id = id;
}

void app_ka_for(bool local, bool v6, uint32_t *keep_alive_ms, uint32_t *idle_timeout_ms)
{
    if (local) {
        *keep_alive_ms = KA_LOCAL_MS;
        *idle_timeout_ms = KA_LOCAL_IDLE_MS;
        return;
    }
    learned_read();
    uint32_t nat = s_learned.nat_ms[v6];
    uint32_t k = nat ? nat / 5 * 4 : KA_DEFAULT_MS;
    if (k < KA_MIN_MS) k = KA_MIN_MS;
    if (k > KA_MAX_MS) k = KA_MAX_MS;
    *keep_alive_ms = k;
    *idle_timeout_ms = 3 * k;
}

uint32_t app_ka_connected(qc_conn_t *c, uint32_t keep_ms)
{
    uint32_t idle = qc_idle_timeout_ms(c);
    if (!keep_ms || keep_ms <= idle / 3) return keep_ms;
    uint32_t k = idle / 3 < 1000 ? 1000 : idle / 3;
    qc_set_keep_alive(c, k);
    ESP_LOGW(TAG, "the relay holds a silent session %lu s: keep-alive %lu ms instead of %lu",
             (unsigned long)(idle / 1000), (unsigned long)k, (unsigned long)keep_ms);
    return k;
}

/* --- the probe ------------------------------------------------------- */

static void on_pong(void *ctx, const uint8_t *d, size_t n)
{
    uint64_t seq, delay;
    if (s_p.st != P_WAITING || !qc_probe_decode(d, n, &seq, &delay)) return;
    if (seq == s_p.seq && delay == s_p.search.delay_ms) s_p.pong = true;
}

static void probe_free(void)
{
    if (s_p.drv) qc_drv_free(s_p.drv, NULL);
    s_p.drv = NULL;
    s_p.st = P_OFF;
}

static bool probe_tick(qc_conn_t *c, void *ctx);

static bool probe_open(int64_t now)
{
    if (!s_p.key) s_p.key = heap_caps_malloc(32, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_p.cert) s_p.cert = heap_caps_malloc(1024, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_p.key || !s_p.cert) return false;
    s_p.cert_len = app_identity_get(s_p.key, s_p.cert, 1024);
    bool floor_only;
    int64_t check_ms = net_time_check_ms(&floor_only);
    s_p.cfg = (qc_driver_config_t){
        .qc = {
            .server_name = s_p.host,
            .server_cn = s_p.host,
            .alpn = QC_PROBE_ALPN,
            .ca_der = s_id->ca, .ca_len = s_id->ca_len,
            .cert_der = s_p.cert, .cert_len = s_p.cert_len,
            .key = s_p.key,
            .idle_timeout_ms = PROBE_IDLE_MS,
            .keep_alive_ms = 0,                    /* silent: its own packets would refresh the mapping */
            .wall_clock_ms = check_ms,
            .wall_clock_is_floor = floor_only,
            .max_packet = CONFIG_APP_MAX_PACKET,
            .cb = { .datagram = on_pong },
        },
        .port = s_p.port,
        .tick = probe_tick,
        .tick_ms = 1000,
    };
    ipaddr_aton(s_p.addr, &s_p.cfg.server);
    s_p.drv = qc_drv_open(&s_p.cfg);
    if (!s_p.drv) return false;
    s_p.st = P_CONNECTING;
    s_p.at_us = now;
    return true;
}

/* The check after a test call counted its result (a pong lost once is
 * tried again first). Lost twice: the network keeps a silent mapping less
 * than the keep-alive relies on: back to 25 s at once, learning again. */
static void check_end(bool pong, uint32_t tried, int64_t now)
{
    if (pong) {
        ESP_LOGI(TAG, "NAT check: a pong after %lu s: the keep-alive of %lu s holds", (unsigned long)(tried / 1000),
                 (unsigned long)(s_p.check_keep_ms / 1000));
        return;
    }
    learned_read();
    ESP_LOGW(TAG, "NAT check: no pong after %lu s, twice: the learned %lu s no longer hold; back to %d s, learning again",
             (unsigned long)(tried / 1000), (unsigned long)(s_learned.nat_ms[s_p.v6] / 1000), KA_DEFAULT_MS / 1000);
    s_learned.nat_ms[s_p.v6] = 0;
    learned_write();
    s_move_after_us = 0;
    s_not_before_us = 0;
    (void)now;
}

/* The search ended or cannot go on. */
static void probe_end(const char *why, int64_t now)
{
    s_p.done = true;
    if (why) {
        s_not_before_us = now + RETRY_US;
        ESP_LOGW(TAG, "NAT probe at %s stopped: %s; again in %lld min", s_p.addr, why,
                 (long long)(RETRY_US / 60000000));
    }
}

static bool probe_tick(qc_conn_t *c, void *ctx)
{
    int64_t now = esp_timer_get_time();
    if (s_p.close || s_p.done) return false;
    if (!net_if_is_up()) {
        probe_end("the network went down", now);
        return false;
    }
    switch (s_p.st) {
    case P_CONNECTING:
        if (qc_is_connected(c)) {
            if (qc_idle_timeout_ms(c) < s_p.search.delay_ms + 10000) {
                probe_end("the relay holds a silent probe too short", now);
                return false;
            }
            s_p.st = P_SETTLING;
            s_p.at_us = now;
        } else if (now - s_p.at_us > HANDSHAKE_US) {
            probe_end("no connection", now);
            return false;
        }
        return true;
    case P_SETTLING:
        if (now - s_p.at_us < SETTLE_US) return true;
        uint8_t ping[QC_PROBE_MAX];
        size_t n = qc_probe_encode(ping, ++s_p.seq, s_p.search.delay_ms);
        if (qc_datagram_send(c, ping, n) != 0) {
            probe_end("the relay takes no datagrams", now);
            return false;
        }
        s_p.pong = false;
        s_p.st = P_WAITING;
        s_p.at_us = now;
        return true;
    case P_WAITING: {
        qc_stats_t st;
        qc_get_stats(c, &st);
        int64_t wait = (int64_t)s_p.search.delay_ms * 1000 + PONG_MARGIN_US + 2LL * st.srtt_us;
        if (!s_p.pong && now - s_p.at_us < wait) return true;
        uint32_t tried = s_p.search.delay_ms;
        bool pong = s_p.pong;
        qc_ka_search_result(&s_p.search, pong);
        ESP_LOGI(TAG, "NAT probe: %s after %lu s", pong ? "pong" : "no pong", (unsigned long)(tried / 1000));
        if (s_p.check && !s_p.search.again) {      /* a check counts its first result */
            check_end(pong, tried, now);
            probe_end(NULL, now);
            return false;
        }
        if (qc_ka_search_done(&s_p.search)) {
            uint32_t nat = s_p.search.good_ms ? s_p.search.good_ms : NAT_SHORT;
            learned_read();
            s_learned.nat_ms[s_p.v6] = nat;
            s_learned.top_ms[s_p.v6] = SEARCH_TOP_MS;
            learned_write();
            uint32_t k, idle;
            app_ka_for(false, s_p.v6, &k, &idle);
            ESP_LOGI(TAG, "NAT probe: the mapping lasts %s%lu s without traffic (%u tries): keep-alive %lu s here",
                     nat == NAT_SHORT ? "under " : nat >= SEARCH_TOP_MS ? "at least " : "",
                     (unsigned long)(nat == NAT_SHORT ? SEARCH_STEP_MS : nat) / 1000,
                     (unsigned)s_p.search.tries, (unsigned long)(k / 1000));
            probe_end(NULL, now);
            return false;
        }
        if (pong) {                                /* the connection is clean: the next ping */
            s_p.st = P_SETTLING;
            s_p.at_us = now - SETTLE_US + 1000000;
            return true;
        }
        /* A lost pong: the relay would send probes for it, with growing
         * gaps, into the next wait. A new connection instead. */
        s_p.close = true;
        return false;
    }
    default:
        return false;
    }
}

void app_ka_step(uint64_t *next_us)
{
    if (!s_p.drv) return;
    if (qc_drv_step(s_p.drv, next_us)) return;
    /* closed */
    pstate_t was = s_p.st;
    bool reopen = s_p.close && !s_p.done;
    probe_free();
    s_p.close = false;
    int64_t now = esp_timer_get_time();
    if (reopen && probe_open(now)) return;
    if (!s_p.done) probe_end(was == P_CONNECTING ? "no connection (no NAT probe there?)" : "the connection ended", now);
}

void app_ka_stop(const char *why)
{
    if (s_p.drv) ESP_LOGI(TAG, "NAT probe stopped: %s", why);
    probe_free();
    s_p.done = false;
    s_p.close = false;
    s_tracked = NULL;
}

void app_ka_forget(void)
{
    s_forget = true;
}

void app_ka_check_after_test(void)
{
    s_check_due = true;
}

void app_ka_status(bool v6, uint32_t *learned_ms, bool *probing)
{
    learned_read();
    *learned_ms = s_learned.nat_ms[v6];
    *probing = s_p.st != P_OFF;
}

/* --- from the session -------------------------------------------------- */

bool app_ka_tick(qc_conn_t *c, bool local, bool v6, uint32_t keep_ms, bool call_idle, const ka_place_t *other,
                 int64_t now)
{
    if (local) {
        if (s_p.drv) app_ka_stop("at a local relay");
        return false;
    }
    if (s_forget) {
        s_forget = false;
        if (s_p.drv) ESP_LOGI(TAG, "NAT probe stopped: forgotten (asked)");
        probe_free();                              /* the session stays the one tracked */
        s_p.done = s_p.close = false;
        learned_read();
        s_learned.nat_ms[0] = s_learned.nat_ms[1] = 0;
        learned_write();
        s_not_before_us = 0;
        s_move_after_us = 0;                       /* back to 25 s at once, not after the gap */
        s_registered_us = now - START_AFTER_US;
        ESP_LOGI(TAG, "the learned keep-alive forgotten (asked)");
    }
    learned_read();
    qc_stats_t st;
    qc_get_stats(c, &st);
    if (c != s_tracked) {
        s_tracked = c;
        s_registered_us = now;
        s_challenges = st.path_challenges;
        s_expiries = 0;
    }
    /* The relay checked a new address of ours: between two keep-alives the
     * NAT let the mapping go and gave a new one. Three in a row (within ten
     * intervals): the learned interval is forgotten. */
    if (st.path_challenges != s_challenges) {
        s_challenges = st.path_challenges;
        if (!s_expiries || now - s_first_expiry_us > 10LL * keep_ms * 1000) {
            s_expiries = 0;
            s_first_expiry_us = now;
        }
        s_expiries++;
        ESP_LOGW(TAG, "the relay checked a new address of ours (%d of %d): the NAT gave a new mapping",
                 s_expiries, EXPIRIES);
        if (s_expiries >= EXPIRIES && s_learned.nat_ms[v6]) {
            ESP_LOGW(TAG, "the learned %lu s forgotten: %d s, learned again in %lld min",
                     (unsigned long)(s_learned.nat_ms[v6] / 1000), KA_DEFAULT_MS / 1000,
                     (long long)(RETRY_US / 60000000));
            s_learned.nat_ms[v6] = 0;
            learned_write();
            s_expiries = 0;
            s_not_before_us = now + RETRY_US;      /* no constant learning */
        }
    }
    /* Opened with another interval than the one for now: a new session at
     * the same relay, while no call runs. */
    uint32_t want, idle;
    app_ka_for(false, v6, &want, &idle);
    if (want != keep_ms && call_idle && !s_p.drv && now >= s_move_after_us) {
        s_move_after_us = now + MOVE_GAP_US;
        ESP_LOGI(TAG, "keep-alive %lu s instead of %lu s: a new session at the relay", (unsigned long)(want / 1000),
                 (unsigned long)(keep_ms / 1000));
        return true;
    }
    /* Learning: no interval for this network yet (or only "at least" a
     * lower top), another relay to ask. */
    if (!s_p.drv && !s_p.done && to_learn(v6) && other && call_idle && now >= s_not_before_us &&
        now - s_registered_us >= START_AFTER_US) {
        memset(&s_p.search, 0, sizeof(s_p.search));
        snprintf(s_p.addr, sizeof(s_p.addr), "%s", other->addr);
        snprintf(s_p.host, sizeof(s_p.host), "%s", other->host);
        s_p.port = other->port;
        s_p.v6 = v6;
        s_p.check = false;
        qc_ka_search_start(&s_p.search, SEARCH_FIRST_MS, s_learned.nat_ms[v6], SEARCH_TOP_MS, SEARCH_STEP_MS);
        ESP_LOGI(TAG, "NAT probe: learning at %s %s port %u, from %lu s, up to %d s", s_p.host, s_p.addr, s_p.port,
                 (unsigned long)(s_p.search.delay_ms / 1000), SEARCH_TOP_MS / 1000);
        if (!probe_open(now)) probe_end("no resources", now);
    }
    /* After a passed test call: does the network still keep a silent
     * mapping as long as this keep-alive relies on? One pong after five
     * fourths of it (the learned value it came from, at most 120 s). */
    if (s_check_due && !s_p.drv && !s_p.done && call_idle) {
        s_check_due = false;
        if (!to_learn(v6) && s_learned.nat_ms[v6] != NAT_SHORT && other) {
            memset(&s_p.search, 0, sizeof(s_p.search));
            snprintf(s_p.addr, sizeof(s_p.addr), "%s", other->addr);
            snprintf(s_p.host, sizeof(s_p.host), "%s", other->host);
            s_p.port = other->port;
            s_p.v6 = v6;
            s_p.check = true;
            s_p.check_keep_ms = want;
            uint32_t d = want / 4 * 5;
            qc_ka_search_start(&s_p.search, d, 0, d, SEARCH_STEP_MS);
            ESP_LOGI(TAG, "NAT check after the test call: a pong after %lu s at %s port %u (keep-alive %lu s)",
                     (unsigned long)(d / 1000), s_p.addr, s_p.port, (unsigned long)(want / 1000));
            if (!probe_open(now)) probe_end("no resources", now);
        }
    }
    if (s_p.done && !s_p.drv) s_p.done = false;    /* ended: a new one may start later */
    return false;
}
