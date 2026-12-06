/*
 * The directors (app_director.h). One question each: after the handshake,
 * one bidirectional stream with an empty request, finished; the director
 * writes its answer and finishes the stream, and the doorbell closes.
 */
#include <string.h>
#include "app_director.h"
#include "app_identity.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "lwip/inet.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"
#include "net_if.h"
#include "net_time.h"
#include "nvs.h"
#include "qc_driver.h"
#include "sdkconfig.h"

static const char *TAG = "director";

#define NVS_NS        "director"
#define NVS_LIST      "list"
#define LIST_MAX      1500                   /* eight directors at their longest */
#define ANSWER_MAX    4096
#define ALPN          CONFIG_APP_NETWORK "-direct-1"
#define ROLE_SUFFIX   ".director." CONFIG_APP_NETWORK
#define ASK_LIMIT_US  (8 * 1000000LL)        /* handshake and answer */
#define V6_LIMIT_US   (4 * 1000000LL)        /* the handshake over IPv6 when IPv4 is left */

typedef struct {
    void (*idle)(void);
    int64_t sid, start_us, connect_limit_us, done_us;
    uint32_t srtt_us;
    bool done, overflow;
    char closed[96];
    char source[DIR_NAME_MAX + 48];          /* the director's name, for the clock */
    uint8_t key[32], cert[1024];
    size_t rx_len;
    char rx[ANSWER_MAX];
} ask_t;

static dir_answer_t *s_held;                  /* in PSRAM, from the first question on */
static bool s_have;
static int64_t s_held_until_us;

static void ask_stream(void *ctx, uint64_t id, const uint8_t *d, size_t n, bool fin)
{
    ask_t *a = ctx;
    if ((int64_t)id != a->sid) return;
    if (a->rx_len + n >= sizeof(a->rx)) {
        a->overflow = true;
    } else {
        memcpy(a->rx + a->rx_len, d, n);
        a->rx_len += n;
    }
    if (fin) a->done = true;
}

static void ask_closed(void *ctx, uint64_t error, bool by_peer, const char *reason)
{
    ask_t *a = ctx;
    snprintf(a->closed, sizeof(a->closed), "%s closed, error 0x%llx %s", by_peer ? "director" : "we",
             (unsigned long long)error, reason ? reason : "");
}

static bool ask_tick(qc_conn_t *c, void *ctx)
{
    ask_t *a = ctx;
    int64_t now = esp_timer_get_time(), spent = now - a->start_us;
    if (a->idle) a->idle();
    if (a->done || a->overflow) {
        if (a->done && !a->done_us) {
            a->done_us = now;
            qc_stats_t st;
            qc_get_stats(c, &st);
            a->srtt_us = st.srtt_us;
            const char *peer = qc_peer_name(c);
            if (peer && peer[0]) snprintf(a->source, sizeof(a->source), "%s", peer);
        }
        return false;                                  /* closes: the asker does */
    }
    if (spent > ASK_LIMIT_US || !net_if_is_up()) return false;
    if (a->connect_limit_us && spent > a->connect_limit_us && !qc_is_connected(c)) return false;
    if (qc_is_connected(c) && a->sid < 0) {
        a->sid = qc_open_bidi(c);
        if (a->sid >= 0) qc_stream_write(c, a->sid, NULL, 0, true);   /* nothing to say */
    }
    return true;
}

/* One director at `ip`: named `name`, or any director of the network when
 * NULL (found by DNS). True with an answer read into the held one. */
static bool ask_one(ask_t *a, const ip_addr_t *ip, uint16_t port, const char *name, bool v4_left)
{
    void (*idle)(void) = a->idle;
    memset(a, 0, offsetof(ask_t, rx));
    a->idle = idle;
    a->sid = -1;
    a->start_us = esp_timer_get_time();
    if (v4_left) a->connect_limit_us = V6_LIMIT_US;
    size_t cert_len = app_identity_get(a->key, a->cert, sizeof(a->cert));
    size_t ca_len;
    const uint8_t *ca = app_identity_ca(&ca_len);
    bool floor_only;
    int64_t check_ms = net_time_check_ms(&floor_only);
    const char *sni = name ? name : CONFIG_APP_DIRECTOR_DNS;
    qc_driver_config_t cfg = {
        .qc = {
            .server_name = sni,
            .server_cn = name,
            .server_cn_suffix = name ? NULL : ROLE_SUFFIX,
            .alpn = ALPN,
            .ca_der = ca, .ca_len = ca_len,
            .cert_der = a->cert, .cert_len = cert_len,
            .key = a->key,
            .idle_timeout_ms = 10000,
            .wall_clock_ms = check_ms,
            .wall_clock_is_floor = floor_only,
            .max_packet = CONFIG_APP_MAX_PACKET,
            .cb = { .stream_data = ask_stream, .closed = ask_closed, .ctx = a },
        },
        .server = *ip,
        .port = port,
        .tick = ask_tick,
        .tick_ctx = a,
        .tick_ms = 50,
    };
    snprintf(a->source, sizeof(a->source), "%s", sni);
    ESP_LOGI(TAG, "asking %s at %s port %u", name ? name : "a director", ipaddr_ntoa(ip), port);
    qc_driver_run(&cfg, NULL);
    memset(a->key, 0, sizeof(a->key));
    if (!a->done) {
        ESP_LOGW(TAG, "no answer from %s: %s", a->source, a->overflow ? "answer too long" :
                 a->closed[0] ? a->closed : "not reached");
        return false;
    }
    if (!dir_parse_answer(a->rx, a->rx_len, CONFIG_APP_NETWORK, s_held)) {
        ESP_LOGW(TAG, "%s: no answer we can use (%u bytes)", a->source, (unsigned)a->rx_len);
        return false;
    }
    s_have = true;
    return true;
}

static int saved_list(dir_place_t *list, int cap, bool *from_flash, char *text, size_t text_cap)
{
    nvs_handle_t h;
    size_t len = text_cap;
    text[0] = 0;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_str(h, NVS_LIST, text, &len) != ESP_OK) text[0] = 0;
        nvs_close(h);
    }
    int n = text[0] ? dir_parse_directors(text, strlen(text), CONFIG_APP_NETWORK, list, cap) : -1;
    *from_flash = n > 0;
    if (n > 0) return n;
    const char *fw = CONFIG_APP_DIRECTORS;
    n = fw[0] ? dir_parse_directors(fw, strlen(fw), CONFIG_APP_NETWORK, list, cap) : 0;
    return n > 0 ? n : 0;
}

/* Keeps `list` in flash, if it is not empty and not what is there. */
static void keep_list(const dir_place_t *list, int n)
{
    if (n <= 0) return;
    char *text = heap_caps_malloc(2 * LIST_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!text) return;
    char *old = text + LIST_MAX;
    size_t len = dir_format_directors(list, n, text, LIST_MAX), old_len = LIST_MAX;
    nvs_handle_t h;
    if (len && nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        if (nvs_get_str(h, NVS_LIST, old, &old_len) != ESP_OK || strcmp(old, text) != 0) {
            if (nvs_set_str(h, NVS_LIST, text) == ESP_OK && nvs_commit(h) == ESP_OK) {
                ESP_LOGI(TAG, "list of %d directors kept", n);
            }
        }
        nvs_close(h);
    }
    free(text);
}

static bool v4_usable(void)
{
    net_if_status_t st;
    net_if_get_status(&st);
    return st.ip4.addr != 0;
}

static bool is_ula(const char *a)
{
    return (a[0] == 'f' || a[0] == 'F') && (a[1] == 'c' || a[1] == 'C' || a[1] == 'd' || a[1] == 'D');
}

static bool ask_list(ask_t *a, const dir_place_t *list, int n)
{
    bool v4 = v4_usable();
    for (int i = 0; i < n; i++) {
        const dir_place_t *p = &list[i];
        ip_addr_t ip;
        bool has4 = p->addr4[0] && v4 && ipaddr_aton(p->addr4, &ip);
        if (p->addr6[0] && net_if_has_ip6(is_ula(p->addr6)) && ipaddr_aton(p->addr6, &ip) &&
            ask_one(a, &ip, p->port6, p->name, has4)) {
            return true;
        }
        if (has4 && ipaddr_aton(p->addr4, &ip) && ask_one(a, &ip, p->port4, p->name, false)) return true;
    }
    return false;
}

/* The DNS name, AAAA then A: any director of the network may answer. */
static bool ask_dns(ask_t *a)
{
    const char *dns = CONFIG_APP_DIRECTOR_DNS;
    if (!dns[0]) return false;
    static const int families[] = { AF_INET6, AF_INET };
    for (int f = 0; f < 2; f++) {
        if (families[f] == AF_INET6 ? !net_if_has_ip6(false) : !v4_usable()) continue;
        struct addrinfo hints = { .ai_family = families[f], .ai_socktype = SOCK_DGRAM }, *res = NULL;
        if (getaddrinfo(dns, NULL, &hints, &res) != 0 || !res) {
            ESP_LOGW(TAG, "%s: no %s address", dns, families[f] == AF_INET6 ? "IPv6" : "IPv4");
            continue;
        }
        ip_addr_t ip;
        if (res->ai_family == AF_INET6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)res->ai_addr;
            inet6_addr_to_ip6addr(ip_2_ip6(&ip), &s6->sin6_addr);
            IP_SET_TYPE(&ip, IPADDR_TYPE_V6);
            ip6_addr_clear_zone(ip_2_ip6(&ip));
        } else {
            struct sockaddr_in *s4 = (struct sockaddr_in *)res->ai_addr;
            inet_addr_to_ip4addr(ip_2_ip4(&ip), &s4->sin_addr);
            IP_SET_TYPE(&ip, IPADDR_TYPE_V4);
        }
        freeaddrinfo(res);
        if (ask_one(a, &ip, CONFIG_APP_RELAY_PORT, NULL, f == 0 && v4_usable())) return true;
    }
    return false;
}

const dir_answer_t *app_director_held(void)
{
    return s_have && esp_timer_get_time() < s_held_until_us ? s_held : NULL;
}

const dir_answer_t *app_director_answer(void (*idle)(void))
{
    int64_t now = esp_timer_get_time();
    if (s_have && now < s_held_until_us) return s_held;
    s_have = false;
    nvs_handle_t h;
    bool saved = false;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        size_t len = 0;
        saved = nvs_get_str(h, NVS_LIST, NULL, &len) == ESP_OK && len > 1;
        nvs_close(h);
    }
    if (!saved && !CONFIG_APP_DIRECTORS[0] && !CONFIG_APP_DIRECTOR_DNS[0]) return NULL;   /* none known */
    if (!s_held) s_held = heap_caps_calloc(1, sizeof(*s_held), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    ask_t *a = heap_caps_calloc(1, sizeof(*a), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    dir_place_t *list = heap_caps_calloc(DIR_MAX_DIRECTORS, sizeof(*list), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    char *text = heap_caps_malloc(LIST_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    bool got = false;
    if (a && list && text && s_held) {
        a->idle = idle;
        bool from_flash;
        int n = saved_list(list, DIR_MAX_DIRECTORS, &from_flash, text, LIST_MAX);
        if (n) ESP_LOGI(TAG, "%d directors on the %s list", n, from_flash ? "saved" : "firmware's");
        got = (n && ask_list(a, list, n)) || ask_dns(a);
    }
    if (got) {
        now = esp_timer_get_time();
        s_held_until_us = now + (int64_t)s_held->valid_for_s * 1000000;
        if (s_held->has_time) {
            net_time_offer(a->source, s_held->time_ms + (now - a->done_us) / 1000, a->srtt_us);
        }
        keep_list(s_held->directors, s_held->n_directors);
        ESP_LOGI(TAG, "%s answered: %d relays, first %s, held %lu s", a->source, s_held->n_relays,
                 s_held->relays[0].name, (unsigned long)s_held->valid_for_s);
    } else if (a && list && text && s_held) {
        ESP_LOGW(TAG, "no director answered");
    }
    free(text);
    free(list);
    free(a);
    return got ? s_held : NULL;
}

void app_director_take_list(const char *json, size_t len)
{
    dir_place_t *list = heap_caps_calloc(DIR_MAX_DIRECTORS, sizeof(*list), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!list) return;
    int n = dir_parse_directors(json, len, CONFIG_APP_NETWORK, list, DIR_MAX_DIRECTORS);
    if (n > 0) keep_list(list, n);
    else ESP_LOGI(TAG, "a list of no directors: the saved one stays");
    free(list);
}
