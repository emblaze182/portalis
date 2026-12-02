/*
 * net_time: SNTP through esp_netif. The local server (Kconfig, by address,
 * once by IPv4 and once by IPv6) is asked first, then the public one: lwIP
 * waits 15 s for an answer before it tries the next server, and the public
 * pool sometimes loses requests.
 *
 * The order follows the addresses the doorbell has: with IPv4 the local
 * server's IPv4 address first; without (a network with IPv6 only) its IPv6
 * address first, and the public server by the IPv6 address its name has,
 * as lwIP would look up the IPv4 one, which cannot be reached. The DNS
 * servers then come from the router's advertisements (RDNSS).
 */
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include "net_time.h"
#include "net_if.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_netif_sntp.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"
#include "lwip/netdb.h"
#include "sdkconfig.h"

static const char *TAG = "net_time";

#define BIT_SYNCED  BIT0
#define POLL_MS     1000
#define RETRY_US    (45 * 1000000LL)   /* three servers at 15 s each */

static EventGroupHandle_t s_bits;
static char s_public_v6[INET6_ADDRSTRLEN];

static void on_sync(struct timeval *tv)
{
    struct tm tm;
    gmtime_r(&tv->tv_sec, &tm);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    ESP_LOGI(TAG, "time synced: %s.%03ld UTC", buf, (long)(tv->tv_usec / 1000));
    xEventGroupSetBits(s_bits, BIT_SYNCED);
}

/* The public server's IPv6 address, as text; NULL if there is none. */
static const char *public_v6(void)
{
    struct addrinfo hints = { .ai_family = AF_INET6, .ai_socktype = SOCK_DGRAM }, *res = NULL;
    if (getaddrinfo(CONFIG_NET_SNTP_SERVER, NULL, &hints, &res) != 0 || !res) {
        ESP_LOGW(TAG, "%s: no IPv6 address found (no DNS server, or none for the name)",
                 CONFIG_NET_SNTP_SERVER);
        return NULL;
    }
    const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)res->ai_addr;
    inet_ntop(AF_INET6, &a->sin6_addr, s_public_v6, sizeof(s_public_v6));
    freeaddrinfo(res);
    return s_public_v6;
}

static void set_servers(bool have4, bool have6)
{
    const char *v4 = CONFIG_NET_SNTP_SERVER_LOCAL, *v6 = CONFIG_NET_SNTP_SERVER_LOCAL_V6;
    const char *list[3] = { 0 };
    int n = 0;
    const char *first = have4 ? v4 : v6, *second = have4 ? v6 : v4;
    if (first[0]) list[n++] = first;
    if (second[0]) list[n++] = second;
    list[n++] = have4 || !have6 ? CONFIG_NET_SNTP_SERVER : public_v6();
    for (int i = 0; i < 3; i++) esp_sntp_setservername(i, list[i]);
    ESP_LOGI(TAG, "servers (%s): %s, %s, %s", have4 ? "IPv4" : have6 ? "IPv6 only" : "no address",
             list[0] ? list[0] : "-", list[1] ? list[1] : "-", list[2] ? list[2] : "-");
}

/* Sets the order whenever the addresses change, and starts SNTP again
 * then and while it has no answer: lwIP backs off for a long time after a
 * failed request (one sent before any address existed). */
static void time_task(void *arg)
{
    int last = -1;
    int64_t started = 0;
    while (1) {
        net_if_status_t st;
        net_if_get_status(&st);
        bool have4 = st.link_up && st.ip4.addr != 0;
        bool have6 = net_if_has_ip6(true);
        int now_key = (have4 ? 1 : 0) | (have6 ? 2 : 0);
        int64_t now = esp_timer_get_time();
        if (now_key && (now_key != last || (!net_time_is_synced() && now - started > RETRY_US))) {
            last = now_key;
            started = now;
            set_servers(have4, have6);
            esp_netif_sntp_start();
        }
        vTaskDelay(pdMS_TO_TICKS(POLL_MS));
    }
}

esp_err_t net_time_start(void)
{
    ESP_RETURN_ON_FALSE(s_bits == NULL, ESP_ERR_INVALID_STATE, TAG, "already started");
    s_bits = xEventGroupCreate();
    ESP_RETURN_ON_FALSE(s_bits, ESP_ERR_NO_MEM, TAG, "no memory");

    esp_sntp_config_t cfg = ESP_NETIF_SNTP_DEFAULT_CONFIG(CONFIG_NET_SNTP_SERVER);
    cfg.sync_cb = on_sync;
    cfg.wait_for_sync = false;
    cfg.start = false;                       /* the task starts it with an address */
    ESP_RETURN_ON_ERROR(esp_netif_sntp_init(&cfg), TAG, "sntp init");
    ESP_RETURN_ON_FALSE(xTaskCreate(time_task, "net_time", 4096, NULL, 3, NULL) == pdPASS,
                        ESP_ERR_NO_MEM, TAG, "task");
    ESP_LOGI(TAG, "SNTP: local %s / %s, public %s", CONFIG_NET_SNTP_SERVER_LOCAL[0] ? CONFIG_NET_SNTP_SERVER_LOCAL : "-",
             CONFIG_NET_SNTP_SERVER_LOCAL_V6[0] ? CONFIG_NET_SNTP_SERVER_LOCAL_V6 : "-", CONFIG_NET_SNTP_SERVER);
    return ESP_OK;
}

bool net_time_is_synced(void)
{
    return s_bits && (xEventGroupGetBits(s_bits) & BIT_SYNCED);
}

esp_err_t net_time_wait_synced(TickType_t timeout)
{
    ESP_RETURN_ON_FALSE(s_bits, ESP_ERR_INVALID_STATE, TAG, "not started");
    EventBits_t b = xEventGroupWaitBits(s_bits, BIT_SYNCED, pdFALSE, pdTRUE, timeout);
    return (b & BIT_SYNCED) ? ESP_OK : ESP_ERR_TIMEOUT;
}

int64_t net_time_now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}
