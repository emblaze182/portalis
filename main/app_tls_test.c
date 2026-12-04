/*
 * Stage 2 test, only with CONFIG_APP_BOOT_TESTS: the doorbell's own TLS 1.3
 * client against rustls (tools/devtest), then the Stage 3 QUIC test.
 *
 * 1. The identity: key and certificate from app_identity.
 * 2. A full handshake with the rustls QUIC-TLS peer (TCP carries only the
 *    handshake bytes per level), then one message each way with the 1-RTT
 *    packet keys, as QUIC derives them (RFC 9001 5.1).
 * 3. A second handshake resumed with the ticket from the first.
 */
#include <string.h>
#include "app_debug_overlay.h"
#include "app_identity.h"
#include "app_tls_test.h"
#include "app_quic_test.h"
#include "app_moqt.h"
#include "dc_aes.h"
#include "dc_sha256.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "net_if.h"
#include "net_time.h"
#include "sdkconfig.h"
#include "tls13.h"
#include "tls13_x509.h"

static const char *TAG = "tls_test";

#define STATUS_LINE  10
#define SERVER_NAME  "relay.test"
#define SERVER_CN    "test.relay." CONFIG_APP_NETWORK

/* Copies for the boot tests. */
static uint8_t s_key[32], s_cert[1024];
static size_t s_cert_len, s_ca_len;
static const uint8_t *s_ca;

/* --- one handshake ----------------------------------------------------- */

typedef struct {
    uint8_t c_ap[32], s_ap[32];
    bool have_ap;
    tls13_ticket_t ticket;
    bool have_ticket;
    int alert;          /* our alert if the handshake failed */
} run_ctx_t;

static void on_secret(void *ctx, tls13_level_t level, bool write, const uint8_t secret[32])
{
    run_ctx_t *r = ctx;
    if (level == TLS13_LEVEL_APP) {
        memcpy(write ? r->c_ap : r->s_ap, secret, 32);
        r->have_ap = true;
    }
}

static void on_ticket(void *ctx, const tls13_ticket_t *t)
{
    run_ctx_t *r = ctx;
    r->ticket = *t;
    r->have_ticket = true;
}

static int send_frame(int s, uint8_t kind, uint8_t level, const uint8_t *d, size_t n)
{
    uint8_t h[4] = { kind, level, (uint8_t)(n >> 8), (uint8_t)n };
    return (send(s, h, 4, 0) == 4 && (n == 0 || send(s, d, n, 0) == (int)n)) ? 0 : -1;
}

static int recv_all(int s, uint8_t *d, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = recv(s, d + got, n - got, 0);
        if (r <= 0) {
            return -1;
        }
        got += r;
    }
    return 0;
}

static void packet_keys(const uint8_t secret[32], uint8_t key[16], uint8_t iv[12])
{
    dc_hkdf_expand_label(secret, "quic key", NULL, 0, key, 16);
    dc_hkdf_expand_label(secret, "quic iv", NULL, 0, iv, 12);
}

/* Returns 0 on success; fills `ms` with the handshake time. Used only by
 * the boot tests (CONFIG_APP_BOOT_TESTS). */
__attribute__((unused)) static int run_handshake(uint16_t port, const tls13_ticket_t *resume, run_ctx_t *r,
                         int64_t *ms, bool *resumed)
{
    static const uint8_t tp[] = { 0x01, 0x02, 0x67, 0x10 };   /* max_idle_timeout 10 s */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = { .tv_sec = 5 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, CONFIG_APP_NET_TEST_SERVER_V4, &to.sin_addr);
    if (connect(s, (struct sockaddr *)&to, sizeof(to)) != 0) {
        ESP_LOGE(TAG, "connect to the TLS peer failed");
        close(s);
        return -1;
    }

    bool cfg_floor;
    int64_t cfg_now = net_time_check_ms(&cfg_floor);
    tls13_config_t cfg = {
        .server_name = SERVER_NAME,
        .server_cn = SERVER_CN,
        .alpn = "moqt-18",
        .ca_der = s_ca, .ca_len = s_ca_len,
        .cert_der = s_cert, .cert_len = s_cert_len,
        .key = s_key,
        .transport_params = tp, .transport_params_len = sizeof(tp),
        .now_ms = cfg_now,
        .now_is_floor = cfg_floor,
        .resume = resume,
        .cb = { .secret = on_secret, .ticket = on_ticket, .ctx = r },
    };
    int64_t t0 = esp_timer_get_time();
    tls13_client_t *c = tls13_client_new(&cfg);
    if (!c) {
        close(s);
        return -1;
    }

    int ret = -1;
    bool check_sent = false, check_ok = false, reported = false;
    static uint8_t frame[4096];
    while (1) {
        for (int lv = 0; lv < TLS13_LEVELS; lv++) {
            const uint8_t *out;
            size_t n = tls13_client_output(c, (tls13_level_t)lv, &out);
            if (n) {
                send_frame(s, 1, (uint8_t)lv, out, n);
                tls13_client_sent(c, (tls13_level_t)lv, n);
            }
        }
        if (tls13_client_done(c) && *ms == 0) {
            *ms = (esp_timer_get_time() - t0) / 1000;
        }
        if (tls13_client_done(c) && r->have_ap && !check_sent) {
            uint8_t key[16], iv[12], msg[64], tag[16];
            packet_keys(r->c_ap, key, iv);
            const char *text = "hello from doorbell";
            size_t n = strlen(text);
            dc_aes128_gcm_t g;
            dc_aes128_gcm_init(&g, key);
            dc_aes128_gcm_seal(&g, iv, (const uint8_t *)"doorbell", 8, (const uint8_t *)text, n, msg, tag);
            dc_aes128_gcm_free(&g);
            memcpy(msg + n, tag, 16);
            send_frame(s, 2, 3, msg, n + 16);
            check_sent = true;
        }
        if (check_ok && reported && (resume || r->have_ticket)) {
            ret = 0;
            break;
        }

        uint8_t h[4];
        if (recv_all(s, h, 4) != 0) {
            ESP_LOGE(TAG, "peer closed or timed out");
            break;
        }
        size_t n = (h[2] << 8) | h[3];
        if (n > sizeof(frame) || recv_all(s, frame, n) != 0) {
            break;
        }
        if (h[0] == 1) {
            int alert = tls13_client_input(c, (tls13_level_t)h[1], frame, n);
            if (alert) {
                r->alert = alert;
                ESP_LOGW(TAG, "handshake refused: alert %d (%s)", alert, tls13_client_error(c));
                break;
            }
        } else if (h[0] == 2) {
            uint8_t key[16], iv[12], plain[64];
            packet_keys(r->s_ap, key, iv);
            dc_aes128_gcm_t g;
            dc_aes128_gcm_init(&g, key);
            check_ok = n > 16 && n - 16 < sizeof(plain) &&
                       dc_aes128_gcm_open(&g, iv, (const uint8_t *)"relay", 5, frame, n - 16,
                                          frame + n - 16, plain) == 0;
            dc_aes128_gcm_free(&g);
            if (check_ok) {
                plain[n - 16] = 0;
                ESP_LOGI(TAG, "1-RTT key check ok: \"%s\"", plain);
            } else {
                ESP_LOGE(TAG, "1-RTT key check failed");
                break;
            }
        } else if (h[0] == 3) {
            ESP_LOGI(TAG, "rustls says: %.*s", (int)n, frame);
            reported = true;
        } else if (h[0] == 4) {
            ESP_LOGE(TAG, "rustls error: %.*s", (int)n, frame);
            break;
        }
    }
    *resumed = tls13_client_resumed(c);
    if (ret == 0) {
        ESP_LOGI(TAG, "%s handshake ok in %lld ms, server %s", *resumed ? "resumed" : "full",
                 (long long)*ms, *tls13_client_peer_cn(c) ? tls13_client_peer_cn(c) : "(resumed)");
    }
    tls13_client_free(c);
    close(s);
    return ret;
}

/* --- the tests ---------------------------------------------------------- */

void app_tls_test_run(void)
{
    s_cert_len = app_identity_get(s_key, s_cert, sizeof(s_cert));
    s_ca = app_identity_ca(&s_ca_len);
#if CONFIG_APP_BOOT_TESTS
    static run_ctx_t full, again;
    int64_t ms_full = 0, ms_res = 0;
    bool resumed_full = false, resumed = false;
    const uint16_t port = CONFIG_APP_DEVTEST_TLS_PORT;
    int r1 = run_handshake(port, NULL, &full, &ms_full, &resumed_full);
    int r2 = (r1 == 0 && full.have_ticket) ? run_handshake(port, &full.ticket, &again, &ms_res, &resumed) : -1;

    /* Rejection paths: each broken peer must be refused with its alert. */
    static const struct { uint16_t offset; int alert; const char *what; } bad[] = {
        { 1, TLS13_ALERT_UNKNOWN_CA, "unknown issuer" },
        { 2, TLS13_ALERT_BAD_CERTIFICATE, "wrong host name" },
        { 3, TLS13_ALERT_BAD_CERTIFICATE, "wrong role" },
        { 4, TLS13_ALERT_CERTIFICATE_EXPIRED, "expired" },
    };
    int refused = 0;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        static run_ctx_t r;
        memset(&r, 0, sizeof(r));
        int64_t ms = 0;
        bool res = false;
        int ret = run_handshake(port + bad[i].offset, NULL, &r, &ms, &res);
        bool ok = ret != 0 && r.alert == bad[i].alert;
        refused += ok;
        if (ok) {
            ESP_LOGI(TAG, "refused as expected: %s (alert %d)", bad[i].what, r.alert);
        } else {
            ESP_LOGE(TAG, "NOT refused correctly: %s (ret %d, alert %d)", bad[i].what, ret, r.alert);
        }
    }

    if (r1 == 0 && r2 == 0 && resumed) {
        debug_overlay_printf(STATUS_LINE, "TLS  rustls ok: full %lldms, resumed %lldms, refused %d/4",
                             (long long)ms_full, (long long)ms_res, refused);
    } else if (r1 == 0) {
        debug_overlay_printf(STATUS_LINE, "TLS  full ok %lldms, resumption FAILED", (long long)ms_full);
    } else {
        debug_overlay_printf(STATUS_LINE, "TLS  handshake FAILED (see log)");
    }

    app_quic_identity_t qid = { s_key, s_cert, s_cert_len, s_ca, s_ca_len };
    app_quic_test_run(&qid);
#else
    debug_overlay_printf(STATUS_LINE, "TLS  boot tests off (CONFIG_APP_BOOT_TESTS)");
#endif
}
