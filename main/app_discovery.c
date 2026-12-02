#include "app_discovery.h"

#include <stdio.h>
#include <string.h>
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/igmp.h"
#include "lwip/mld6.h"
#include "lwip/tcpip.h"
#include "lwip/udp.h"
#include "net_if.h"
#include "sdkconfig.h"

static const char *TAG = "discovery";

#define QUESTION_LEN   128
#define HEAD           (4 + 1 + 8)            /* magic, kind, nonce */
#define K_QUESTION     1
#define K_ANSWER       2
#define K_ANNOUNCE     3
#define EVERY_US       (5 * 60 * 1000000LL)   /* ask again this often */
#define FORGET_US      (15 * 60 * 1000000LL)  /* a relay not heard this long is gone */
#define REST_US        (10 * 60 * 1000000LL)  /* not reached: not offered this long */

static struct udp_pcb *s_pcb;
static ip_addr_t s_group4, s_group6;
static uint64_t s_nonce;
static SemaphoreHandle_t s_lock;
static found_relay_t s_found;
static int64_t s_heard_us, s_rest_until_us;
static bool s_have;

static struct netif *lwip_netif(void)
{
    esp_netif_t *n = net_if_netif();
    return n ? (struct netif *)esp_netif_get_netif_impl(n) : NULL;
}

/* A relay's name: letters, digits and hyphens, as a host label. */
static bool name_ok(const uint8_t *n, size_t len)
{
    if (len == 0 || len > 63) return false;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = n[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}

/* lwIP thread, core lock held. */
static void on_recv(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *src, u16_t src_port)
{
    uint8_t b[QUESTION_LEN];
    size_t n = p->tot_len < sizeof(b) ? p->tot_len : sizeof(b);
    pbuf_copy_partial(p, b, (u16_t)n, 0);
    pbuf_free(p);
    if (n < HEAD + 3 || memcmp(b, "RSD1", 4) != 0) return;
    uint8_t kind = b[4];
    uint64_t nonce = 0;
    for (int i = 0; i < 8; i++) nonce = nonce << 8 | b[5 + i];
    if (kind == K_ANSWER && nonce != s_nonce) return;        /* not an answer to us */
    if (kind != K_ANSWER && kind != K_ANNOUNCE) return;
    uint16_t port = (uint16_t)(b[HEAD] << 8 | b[HEAD + 1]);
    size_t len = b[HEAD + 2];
    if (HEAD + 3 + len > n || !name_ok(b + HEAD + 3, len) || port == 0) return;
    found_relay_t f = { .port = port, .v6 = IP_IS_V6(src) };
    ipaddr_ntoa_r(src, f.addr, sizeof(f.addr));
    char *pct = strchr(f.addr, '%');                       /* no zone in the text */
    if (pct) *pct = '\0';
    snprintf(f.host, sizeof(f.host), "%.*s.relay.%s", (int)len, (const char *)(b + HEAD + 3), CONFIG_APP_NETWORK);
    if (xSemaphoreTake(s_lock, 0) == pdTRUE) {
        bool news = !s_have || strcmp(f.addr, s_found.addr) || strcmp(f.host, s_found.host) || f.port != s_found.port;
        /* IPv4 and IPv6 answers of the same relay: keep IPv4 (the one the
         * doorbell always has), unless only IPv6 answers. */
        if (news && s_have && s_found.v6 == false && f.v6 && !strcmp(f.host, s_found.host)) news = false;
        if (news) s_found = f;
        s_have = true;
        s_heard_us = esp_timer_get_time();
        xSemaphoreGive(s_lock);
        if (news) ESP_LOGI(TAG, "%s %s at %s port %u", kind == K_ANSWER ? "local relay" : "local relay announced",
                           f.host, f.addr, port);
    }
}

static void ask(void)
{
    uint8_t q[QUESTION_LEN] = { 'R', 'S', 'D', '1', K_QUESTION };
    s_nonce = ((uint64_t)esp_random() << 32) | esp_random();
    for (int i = 0; i < 8; i++) q[5 + i] = (uint8_t)(s_nonce >> (56 - 8 * i));
    net_if_status_t st;
    net_if_get_status(&st);
    LOCK_TCPIP_CORE();
    struct netif *nif = lwip_netif();
    if (nif) {
        if (st.ip4.addr) {
            struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, sizeof(q), PBUF_RAM);
            if (p) {
                memcpy(p->payload, q, sizeof(q));
                udp_sendto_if(s_pcb, p, &s_group4, CONFIG_APP_DISCOVERY_PORT, nif);
                pbuf_free(p);
            }
        }
        if (st.ip6_count) {
            struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, sizeof(q), PBUF_RAM);
            if (p) {
                memcpy(p->payload, q, sizeof(q));
                ip6_addr_assign_zone(ip_2_ip6(&s_group6), IP6_MULTICAST, nif);
                udp_sendto_if(s_pcb, p, &s_group6, CONFIG_APP_DISCOVERY_PORT, nif);
                pbuf_free(p);
            }
        }
    }
    UNLOCK_TCPIP_CORE();
    ESP_LOGD(TAG, "asked");
}

/* Asks when the network comes up, when its addresses change, and every
 * EVERY_US; joins the groups for announcements. */
static void discovery_task(void *arg)
{
    int last = -1;
    int64_t next = 0;
    bool joined4 = false, joined6 = false;
    while (1) {
        net_if_status_t st;
        net_if_get_status(&st);
        int key = st.link_up ? (int)(st.ip4.addr & 0xFFFF) * 16 + st.ip6_count : -1;
        int64_t now = esp_timer_get_time();
        if (st.link_up && (st.ip4.addr || st.ip6_count)) {
            LOCK_TCPIP_CORE();
            struct netif *nif = lwip_netif();
            if (nif && st.ip4.addr && !joined4) joined4 = igmp_joingroup_netif(nif, ip_2_ip4(&s_group4)) == ERR_OK;
            if (nif && st.ip6_count && !joined6) joined6 = mld6_joingroup_netif(nif, ip_2_ip6(&s_group6)) == ERR_OK;
            UNLOCK_TCPIP_CORE();
            if (key != last || now >= next) {
                last = key;
                next = now + EVERY_US;
                ask();
            }
        } else {
            last = -1;
            joined4 = joined6 = false;
        }
        vTaskDelay(pdMS_TO_TICKS(2000));
    }
}

esp_err_t app_discovery_start(void)
{
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) return ESP_ERR_NO_MEM;
    ipaddr_aton(CONFIG_APP_DISCOVERY_GROUP_V4, &s_group4);
    ipaddr_aton(CONFIG_APP_DISCOVERY_GROUP_V6, &s_group6);
    LOCK_TCPIP_CORE();
    s_pcb = udp_new_ip_type(IPADDR_TYPE_ANY);
    err_t e = s_pcb ? udp_bind(s_pcb, IP_ANY_TYPE, CONFIG_APP_DISCOVERY_PORT) : ERR_MEM;
    if (e == ERR_OK) {
        udp_set_multicast_ttl(s_pcb, 1);                   /* stays on this network */
        udp_recv(s_pcb, on_recv, NULL);
    }
    UNLOCK_TCPIP_CORE();
    if (e != ERR_OK) {
        ESP_LOGE(TAG, "no endpoint on port %d", CONFIG_APP_DISCOVERY_PORT);
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "asking for local relays on %s, %s port %d", CONFIG_APP_DISCOVERY_GROUP_V4,
             CONFIG_APP_DISCOVERY_GROUP_V6, CONFIG_APP_DISCOVERY_PORT);
    return xTaskCreate(discovery_task, "discovery", 3072, NULL, 3, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}

bool app_discovery_found(found_relay_t *out)
{
    if (!s_lock) return false;
    int64_t now = esp_timer_get_time();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = s_have && now - s_heard_us < FORGET_US && now >= s_rest_until_us;
    if (ok) *out = s_found;
    xSemaphoreGive(s_lock);
    return ok;
}

void app_discovery_rest(void)
{
    if (!s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_rest_until_us = esp_timer_get_time() + REST_US;
    xSemaphoreGive(s_lock);
    ESP_LOGW(TAG, "local relay not reached: the configured relay for %lld min", (long long)(REST_US / 60000000));
}
