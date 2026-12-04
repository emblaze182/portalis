/*
 * The doorbell's identity, its enrollment and renewal, see
 * app_identity.h.
 *
 * Init method at daphnis's issuer door (ALPN "<network>-enroll-1"):
 * the doorbell connects with its birth certificate, checks the server
 * against the built-in issuer (name test.enroll.<network>), opens one
 * bidirectional stream and sends a PKCS#10 request for a new key, then FIN.
 * The answer is one byte, 0 followed by the new certificate or 1 followed by
 * the reason, then FIN. The door takes birth certificates only: a working
 * certificate is renewed over MoQT, the request signed with the current key,
 * the answer the same.
 *
 * Birth partition layout: "DBBIRTH1", the 32-byte private key, the
 * certificate's length (2 bytes, big-endian), the certificate (DER).
 */
#include "app_identity.h"

#include <string.h>
#include "app_debug_overlay.h"
#include "dc_p256.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "net_if.h"
#include "net_time.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "qc_driver.h"
#include "sdkconfig.h"
#include "tls13_x509.h"

static const char *TAG = "identity";

#define STATUS_LINE    10
#define NVS_NS         "doorbell"
#define ENROLL_HOST    "test.enroll." CONFIG_APP_NETWORK
#define ENROLL_ALPN    CONFIG_APP_NETWORK "-enroll-1"
#define RENEW_LABEL    CONFIG_APP_NETWORK "-renewal-1"   /* signed, not sent */
#define ENROLL_LIMIT_US (15 * 1000000LL)
#define V6_CONNECT_US  (4 * 1000000LL)  /* IPv6 handshake limit when IPv4 is left */
#define RETRY_FIRST_S  10
#define RETRY_MAX_S    300
#define RENEW_CHECK_S  600              /* the renewal task looks this often */
#define REFUSED_AGAIN_US (600 * 1000000LL)  /* at most one enrollment this often for refusals */
#define RENEW_RETRY_US (10 * 60 * 1000000LL)  /* after a refusal: a new request then */
#define RENEW_AGAIN_US (2 * 60 * 1000000LL)   /* no answer: the same request again then */
#define CERT_MAX       1024
/* The enrollment server; the test server if not set. */
#define SERVER_V4      (CONFIG_APP_SERVER_V4[0] ? CONFIG_APP_SERVER_V4 : CONFIG_APP_NET_TEST_SERVER_V4)
#define SERVER_V6      CONFIG_APP_SERVER_V6

extern const uint8_t issuer_der_start[] asm("_binary_issuer_der_start");
extern const uint8_t issuer_der_end[] asm("_binary_issuer_der_end");

static SemaphoreHandle_t s_lock;
static char s_name[64], s_serial[13];
/* The working pair, guarded by s_lock. */
static uint8_t s_key[32];
static uint8_t s_cert[CERT_MAX];
static size_t s_cert_len;
static int64_t s_not_before, s_not_after;
/* Renewal over MoQT: the request waiting to be sent and its new key,
 * guarded by s_lock. */
static uint8_t s_new_key[32];
static uint8_t s_req[600];
static size_t s_req_len;
static int64_t s_req_next_us;           /* not handed out again before this */
static bool s_renew_force;              /* test: renew now (APP_ENROLL_TEST_RENEW) */
/* The birth pair, from the `birth` partition. */
static uint8_t s_birth_key[32];
static uint8_t s_birth_cert[CERT_MAX];
static size_t s_birth_len;

const char *app_identity_name(void) { return s_name; }

void app_identity_server_name(char *out, size_t cap, const char *name, const char *role)
{
    snprintf(out, cap, "%s.%s.%s", name, role, CONFIG_APP_NETWORK);
}

const uint8_t *app_identity_ca(size_t *len)
{
    *len = issuer_der_end - issuer_der_start;
    return issuer_der_start;
}

size_t app_identity_get(uint8_t key[32], uint8_t *cert, size_t cap)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    size_t n = s_cert_len <= cap ? s_cert_len : 0;
    memcpy(key, s_key, 32);
    memcpy(cert, s_cert, n);
    xSemaphoreGive(s_lock);
    return n;
}

/* A working certificate: for this key, from the issuer, with our name.
 * `margin_s`: must stay valid at least that much longer. */
static bool working_valid(const uint8_t key[32], const uint8_t *cert, size_t len, int64_t margin_s,
                          int64_t *nb, int64_t *na)
{
    x509_cert_t c, ca;
    uint8_t pub[65];
    size_t ca_len;
    const uint8_t *ca_der = app_identity_ca(&ca_len);
    if (!len || x509_parse(cert, len, &c) != 0 || x509_parse(ca_der, ca_len, &ca) != 0 ||
        dc_p256_public(key, pub) != 0) {
        return false;
    }
    /* Before an agreed time, only the end against the floor (net_time.h):
     * a certificate issued after the floor is not "not yet valid". */
    bool floor_only;
    int64_t now = net_time_check_ms(&floor_only) / 1000;
    if (nb) *nb = c.not_before;
    if (na) *na = c.not_after;
    return memcmp(c.pub, pub, 65) == 0 && x509_signed_by(&c, &ca) && strcmp(c.cn, s_name) == 0 &&
           (floor_only || now >= c.not_before) && now + margin_s < c.not_after;
}

static void load_birth(void)
{
    const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "birth");
    uint8_t head[8 + 32 + 2];
    if (!p || esp_partition_read(p, 0, head, sizeof(head)) != ESP_OK || memcmp(head, "DBBIRTH1", 8) != 0) {
        ESP_LOGW(TAG, "no birth certificate (tools/factory/birth.sh writes it)");
        return;
    }
    size_t n = (head[40] << 8) | head[41];
    x509_cert_t c;
    uint8_t pub[65];
    if (n > sizeof(s_birth_cert) || esp_partition_read(p, sizeof(head), s_birth_cert, n) != ESP_OK ||
        x509_parse(s_birth_cert, n, &c) != 0 || dc_p256_public(head + 8, pub) != 0 || memcmp(pub, c.pub, 65) != 0) {
        ESP_LOGE(TAG, "birth partition unreadable");
        return;
    }
    if (strcmp(c.cn, s_serial) != 0) {
        ESP_LOGE(TAG, "the birth certificate is for %s, this doorbell is %s: not used", c.cn, s_serial);
        return;
    }
    memcpy(s_birth_key, head + 8, 32);
    s_birth_len = n;
    ESP_LOGI(TAG, "birth certificate for %s", c.cn);
}

/* --- one enrollment over QUIC ------------------------------------------- */

typedef struct {
    const uint8_t *csr;
    size_t csr_len, csr_sent;
    int64_t sid;
    int64_t start_us;
    int64_t connect_limit_us;   /* 0: none; else give up unconnected after it */
    uint8_t rx[CERT_MAX + 128];
    size_t rx_len;
    bool overflow, done;
    char closed[80];
} enr_t;

static void enr_stream(void *ctx, uint64_t id, const uint8_t *d, size_t n, bool fin)
{
    enr_t *e = ctx;
    if ((int64_t)id != e->sid) return;
    if (e->rx_len + n > sizeof(e->rx)) {
        e->overflow = true;
    } else {
        memcpy(e->rx + e->rx_len, d, n);
        e->rx_len += n;
    }
    if (fin) e->done = true;
}

static void enr_closed(void *ctx, uint64_t error, bool by_peer, const char *reason)
{
    enr_t *e = ctx;
    snprintf(e->closed, sizeof(e->closed), "%s closed, error 0x%llx %s", by_peer ? "server" : "we",
             (unsigned long long)error, reason ? reason : "");
}

static bool enr_tick(qc_conn_t *c, void *ctx)
{
    enr_t *e = ctx;
    int64_t spent = esp_timer_get_time() - e->start_us;
    if (e->done || spent > ENROLL_LIMIT_US) return false;
    if (e->connect_limit_us && spent > e->connect_limit_us && !qc_is_connected(c)) return false;
    if (qc_is_connected(c)) {
        if (e->sid < 0) e->sid = qc_open_bidi(c);
        if (e->sid >= 0 && e->csr_sent < e->csr_len) {
            e->csr_sent += qc_stream_write(c, e->sid, e->csr + e->csr_sent, e->csr_len - e->csr_sent, true);
        }
    }
    return true;
}

/* A unique local address (fc00::/7): reached from our own unique local
 * address, on the LAN. */
static bool is_ula(const char *a)
{
    return (a[0] == 'f' || a[0] == 'F') && (a[1] == 'c' || a[1] == 'C' || a[1] == 'd' || a[1] == 'D');
}

static bool install(const uint8_t new_key[32], const uint8_t *cert, size_t len);

/* Enrolls a new key with the given certificate shown; installs the new
 * pair on success. Returns 0 or -1. */
static int enroll(const uint8_t *show_key, const uint8_t *show_cert, size_t show_len, const char *what)
{
    static uint8_t new_key[32], new_pub[65], csr[600];
    static enr_t e;
    dc_p256_keygen(new_key, new_pub);
    size_t csr_len = x509_make_csr(s_name, new_key, new_pub, csr, sizeof(csr));
    if (!csr_len) return -1;

    /* IPv6 first, as the relay: the server's IPv6 address when the
     * doorbell has an address that reaches it, then IPv4 if it has one. */
    const char *addrs[2];
    int n = 0;
    if (SERVER_V6[0] && net_if_has_ip6(is_ula(SERVER_V6))) addrs[n++] = SERVER_V6;
    net_if_status_t st;
    net_if_get_status(&st);
    if (st.ip4.addr != 0 || n == 0) addrs[n++] = SERVER_V4;
    for (int k = 0; k < n; k++) {
        const char *addr = addrs[k];
        memset(&e, 0, sizeof(e));
        e.csr = csr;
        e.csr_len = csr_len;
        e.sid = -1;
        e.start_us = esp_timer_get_time();
        if (k < n - 1) e.connect_limit_us = V6_CONNECT_US;   /* IPv4 is left to try */
        size_t ca_len;
        const uint8_t *ca = app_identity_ca(&ca_len);
        bool floor_only;
        int64_t check_ms = net_time_check_ms(&floor_only);
        qc_driver_config_t cfg = {
            .qc = {
                .server_name = ENROLL_HOST,
                .server_cn = ENROLL_HOST,
                .alpn = ENROLL_ALPN,
                .ca_der = ca, .ca_len = ca_len,
                .cert_der = show_cert, .cert_len = show_len,
                .key = show_key,
                .idle_timeout_ms = 10000,
                .wall_clock_ms = check_ms,
                .wall_clock_is_floor = floor_only,
                .max_packet = CONFIG_APP_MAX_PACKET,
                .cb = { .stream_data = enr_stream, .closed = enr_closed, .ctx = &e },
            },
            .port = CONFIG_APP_ENROLL_PORT,
            .tick = enr_tick,
            .tick_ctx = &e,
            .tick_ms = 50,
        };
        ipaddr_aton(addr, &cfg.server);
        ESP_LOGI(TAG, "enrolling at %s port %d with the %s certificate", addr, CONFIG_APP_ENROLL_PORT, what);
        qc_driver_run(&cfg, NULL);
        if (e.done) break;
    }

    if (!e.done || e.overflow || e.rx_len < 1) {
        ESP_LOGE(TAG, "enrollment failed: %s", e.closed[0] ? e.closed :
                 e.overflow ? "answer too long" : "no answer");
        return -1;
    }
    if (e.rx[0] != 0) {
        ESP_LOGE(TAG, "enrollment refused: %.*s", (int)e.rx_len - 1, e.rx + 1);
        return -1;
    }
    int r = install(new_key, e.rx + 1, e.rx_len - 1) ? 0 : -1;
    memset(new_key, 0, sizeof(new_key));
    return r;
}

/* Stores and uses a new pair, if the certificate fits the key, comes from
 * the issuer, names us and is valid now. */
static bool install(const uint8_t new_key[32], const uint8_t *cert, size_t len)
{
    int64_t nb, na;
    if (len > CERT_MAX || !working_valid(new_key, cert, len, 0, &nb, &na)) {
        ESP_LOGE(TAG, "the certificate received does not fit (key, issuer, name or time)");
        return false;
    }
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, "devkey", new_key, 32);
        nvs_set_blob(h, "cert", cert, len);
        nvs_commit(h);
        nvs_close(h);
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    memcpy(s_key, new_key, 32);
    memcpy(s_cert, cert, len);
    s_cert_len = len;
    s_not_before = nb;
    s_not_after = na;
    xSemaphoreGive(s_lock);
    ESP_LOGI(TAG, "new key and certificate, valid %lld days", (long long)((na - net_time_now_ms() / 1000) / 86400));
    return true;
}

/* The init method: with the birth certificate, when there is no valid
 * working certificate. */
static int enroll_now(void)
{
    if (!s_birth_len) {
        ESP_LOGE(TAG, "no valid certificate and no birth certificate: cannot enroll");
        return -1;
    }
    return enroll(s_birth_key, s_birth_cert, s_birth_len, "birth");
}

static int64_t renew_at(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    int64_t at = s_not_before + (s_not_after - s_not_before) * 2 / 3;
    xSemaphoreGive(s_lock);
    return at;
}

/* Makes the next request when a renewal is due: a new key each time. */
static void prepare_request(void)
{
    static uint8_t key[32], pub[65], csr[sizeof(s_req)];
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool have = s_req_len > 0;
    xSemaphoreGive(s_lock);
    if (have) return;
    dc_p256_keygen(key, pub);
    size_t n = x509_make_csr(s_name, key, pub, csr, sizeof(csr));
    if (!n) {
        ESP_LOGE(TAG, "renewal: no certificate request made");
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    memcpy(s_new_key, key, 32);
    memcpy(s_req, csr, n);
    s_req_len = n;
    xSemaphoreGive(s_lock);
    memset(key, 0, sizeof(key));
    ESP_LOGI(TAG, "renewal due: request ready, sent over the relay (cert-request)");
}

size_t app_identity_renewal_request(uint8_t *out, size_t cap)
{
    /* Only the MoQT task calls this: the copies may be static. */
    static uint8_t csr[sizeof(s_req)], key[32], cert[CERT_MAX];
    size_t csr_len = 0, cert_len = 0;
    if (!net_time_is_synced()) return 0;              /* the issuer allows 10 minutes */
    int64_t now = esp_timer_get_time();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_req_len && now >= s_req_next_us) {
        memcpy(csr, s_req, s_req_len);
        csr_len = s_req_len;
        memcpy(key, s_key, 32);                        /* the current pair signs */
        memcpy(cert, s_cert, s_cert_len);
        cert_len = s_cert_len;
        s_req_next_us = now + RENEW_AGAIN_US;          /* not again while it runs */
    }
    xSemaphoreGive(s_lock);
    if (!csr_len) return 0;
    size_t n = x509_renewal_envelope(RENEW_LABEL, (uint64_t)(net_time_now_ms() / 1000), cert, cert_len, csr, csr_len,
                                     key, out, cap);
    memset(key, 0, sizeof(key));
    if (!n) ESP_LOGE(TAG, "renewal: request not signed (certificate %u B, request %u B, room %u B)",
                     (unsigned)cert_len, (unsigned)csr_len, (unsigned)cap);
    return n;
}

bool app_identity_renewal_answer(const uint8_t *data, size_t len)
{
    static uint8_t key[32];
    if (len < 1) {
        app_identity_renewal_failed("empty answer");
        return false;
    }
    if (data[0] != 0) {
        ESP_LOGE(TAG, "renewal refused: %.*s", (int)len - 1, data + 1);
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_req_len = 0;                                 /* a new key next time */
        s_req_next_us = esp_timer_get_time() + RENEW_RETRY_US;
        xSemaphoreGive(s_lock);
        return false;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    memcpy(key, s_new_key, 32);
    bool waiting = s_req_len > 0;
    xSemaphoreGive(s_lock);
    bool ok = waiting && install(key, data + 1, len - 1);
    memset(key, 0, sizeof(key));
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_req_len = 0;
    if (ok) {
        s_renew_force = false;
        memset(s_new_key, 0, sizeof(s_new_key));
    } else {
        s_req_next_us = esp_timer_get_time() + RENEW_RETRY_US;
    }
    xSemaphoreGive(s_lock);
    if (ok) ESP_LOGI(TAG, "renewed over the relay: used from the next connection on");
    return ok;
}

void app_identity_renewal_failed(const char *why)
{
    ESP_LOGW(TAG, "renewal: %s; the same request again in %lld s", why, (long long)(RENEW_AGAIN_US / 1000000));
}

/* A relay refused our certificate (app_identity_refused): without a time
 * of its own the doorbell cannot tell that its certificate ran out while
 * it was off, so the relay's word is taken and it enrolls again. */
static TaskHandle_t s_renew_task;
static volatile bool s_refused;
static int64_t s_refused_enrolled_us = -REFUSED_AGAIN_US;

void app_identity_refused(const char *why)
{
    int64_t now = esp_timer_get_time();
    if (now - s_refused_enrolled_us < REFUSED_AGAIN_US) {
        ESP_LOGW(TAG, "a relay refused our certificate (%s); enrolled again lately, not now", why);
        return;
    }
    ESP_LOGW(TAG, "a relay refused our certificate (%s): enrolling with the birth certificate", why);
    s_refused = true;
    if (s_renew_task) xTaskNotifyGive(s_renew_task);
}

static void renew_task(void *arg)
{
    int64_t check_s = s_renew_force ? 5 : RENEW_CHECK_S;
    while (1) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(check_s * 1000));
        check_s = RENEW_CHECK_S;
        if (s_refused) {
            s_refused = false;
            s_refused_enrolled_us = esp_timer_get_time();
            if (net_if_is_up()) enroll_now();
            continue;
        }
        if (!net_time_is_synced()) continue;
        static uint8_t key[32], cert[CERT_MAX];
        size_t len = app_identity_get(key, cert, sizeof(cert));
        if (!working_valid(key, cert, len, 0, NULL, NULL)) {
            /* Renewal failed until the end: the birth certificate again. */
            ESP_LOGW(TAG, "the working certificate ran out: enrolling with the birth certificate");
            if (net_if_is_up()) enroll_now();
            continue;
        }
        if (s_renew_force || net_time_now_ms() / 1000 >= renew_at()) {
            prepare_request();
        }
    }
}

esp_err_t app_identity_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_ETH);
    snprintf(s_serial, sizeof(s_serial), "%02x%02x%02x%02x%02x%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    snprintf(s_name, sizeof(s_name), "xx/test/doorbell-%s", s_serial);

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        err = nvs_flash_init();
    }
    nvs_handle_t h;
    if (err == ESP_OK && nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        size_t kl = sizeof(s_key), cl = sizeof(s_cert);
        if (nvs_get_blob(h, "devkey", s_key, &kl) != ESP_OK || kl != 32 ||
            nvs_get_blob(h, "cert", s_cert, &cl) != ESP_OK) {
            cl = 0;
        }
        s_cert_len = cl;
        nvs_close(h);
    }
    load_birth();

    if (working_valid(s_key, s_cert, s_cert_len, 0, &s_not_before, &s_not_after)) {
        ESP_LOGI(TAG, "%s: certificate valid %lld more days, renewal from day %lld", s_name,
                 (long long)((s_not_after - net_time_now_ms() / 1000) / 86400),
                 (long long)((renew_at() - s_not_before) / 86400));
#if CONFIG_APP_ENROLL_TEST_RENEW
        ESP_LOGW(TAG, "test: renewing over the relay at the first session");
        s_renew_force = true;
#endif
    } else {
        s_cert_len = 0;
        int wait_s = RETRY_FIRST_S;
        debug_overlay_printf(STATUS_LINE, "ID   enrolling %s", s_name);
        while (enroll_now() != 0) {
            debug_overlay_printf(STATUS_LINE, "ID   enrollment failed, again in %d s", wait_s);
            vTaskDelay(pdMS_TO_TICKS(wait_s * 1000));
            wait_s = wait_s * 2 > RETRY_MAX_S ? RETRY_MAX_S : wait_s * 2;
        }
    }
    debug_overlay_printf(STATUS_LINE, "ID   %s", s_name);
    return xTaskCreate(renew_task, "renew", 16 * 1024, NULL, 3, &s_renew_task) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}
