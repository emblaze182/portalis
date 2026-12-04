/*
 * The network and its status.
 *
 * 1. Brings the network up and waits for correct time.
 * 2. Shows the link, addresses and time on the debug panel of the screen.
 *
 * Only with the boot tests (CONFIG_APP_BOOT_TESTS, the Stage 1 test):
 * 3. Answers every UDP datagram on CONFIG_APP_NET_TEST_UDP_PORT with the same
 *    bytes (checked from a computer with tools/udp_echo_check.py).
 * 4. Once per second sends a ping to the test server (a UDP echo server in
 *    local Docker, tools/docker) over IPv4 and IPv6, and measures the round
 *    trip. Off otherwise: an open echo port answers anyone.
 */
#include <string.h>
#include <time.h>
#include "app_net_test.h"
#include "app_debug_overlay.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/ip_addr.h"
#include "net_if.h"
#include "net_time.h"
#include "net_udp.h"
#include "sdkconfig.h"

static const char *TAG = "net_test";

#if CONFIG_APP_BOOT_TESTS
#define PING_MAGIC 0x44425031u   /* "DBP1" */

typedef struct {
    uint32_t magic;
    uint32_t seq;
    int64_t sent_us;
} __attribute__((packed)) ping_t;

typedef struct {
    const char *name;
    ip_addr_t addr;
    bool enabled;
    uint32_t sent;
    uint32_t received;
    int64_t last_rtt_us;
} ping_target_t;

static net_udp_t *s_echo;
static net_udp_t *s_ping;
static volatile uint32_t s_echo_count;
static ping_target_t s_targets[2] = {
    { .name = "v4" },
    { .name = "v6" },
};

/* --- echo service ------------------------------------------------------ */

static void on_echo(net_udp_t *udp, struct pbuf *p, const ip_addr_t *src,
                    uint16_t src_port, void *ctx)
{
    s_echo_count++;
    net_udp_send_locked(udp, src, src_port, p);
    pbuf_free(p);
}

/* --- ping to the test server ------------------------------------------- */

static void on_ping_reply(net_udp_t *udp, struct pbuf *p, const ip_addr_t *src,
                          uint16_t src_port, void *ctx)
{
    ping_t pkt;
    if (p->tot_len == sizeof(pkt) && pbuf_copy_partial(p, &pkt, sizeof(pkt), 0) == sizeof(pkt)
        && pkt.magic == PING_MAGIC) {
        ping_target_t *t = &s_targets[IP_IS_V6(src) ? 1 : 0];
        t->received++;
        t->last_rtt_us = esp_timer_get_time() - pkt.sent_us;
    }
    pbuf_free(p);
}

static void ping_setup(void)
{
    const char *cfg[2] = { CONFIG_APP_NET_TEST_SERVER_V4, CONFIG_APP_NET_TEST_SERVER_V6 };
    for (int i = 0; i < 2; i++) {
        s_targets[i].enabled = cfg[i][0] && ipaddr_aton(cfg[i], &s_targets[i].addr);
        if (cfg[i][0] && !s_targets[i].enabled) {
            ESP_LOGW(TAG, "bad server address '%s'", cfg[i]);
        }
    }
    if ((s_targets[0].enabled || s_targets[1].enabled)
        && net_udp_open(0, on_ping_reply, NULL, &s_ping) != ESP_OK) {
        s_targets[0].enabled = s_targets[1].enabled = false;
    }
}

static void ping_send(void)
{
    for (int i = 0; i < 2; i++) {
        ping_target_t *t = &s_targets[i];
        if (!t->enabled) {
            continue;
        }
        ping_t pkt = { .magic = PING_MAGIC, .seq = t->sent, .sent_us = esp_timer_get_time() };
        if (net_udp_send(s_ping, &t->addr, CONFIG_APP_NET_TEST_SERVER_PORT, &pkt, sizeof(pkt)) == ESP_OK) {
            t->sent++;
        }
    }
}

#endif /* CONFIG_APP_BOOT_TESTS */

/* --- status panel ------------------------------------------------------ */

static void show_status(void)
{
    net_if_status_t st;
    net_if_get_status(&st);

    debug_overlay_printf(0, "portalis stage 1   up %llus   heap %uk / %uM",
                         (unsigned long long)(esp_timer_get_time() / 1000000),
                         (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
                         (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / (1024 * 1024)));
    if (st.link_up) {
        debug_overlay_printf(1, "LINK up   %02x:%02x:%02x:%02x:%02x:%02x",
                             st.mac[0], st.mac[1], st.mac[2], st.mac[3], st.mac[4], st.mac[5]);
    } else {
        debug_overlay_printf(1, "LINK down");
    }
    if (st.ip4.addr) {
        debug_overlay_printf(2, "IPv4 " IPSTR, IP2STR(&st.ip4));
    } else {
        debug_overlay_printf(2, "IPv4 -");
    }

    char buf[48];
    const esp_ip6_addr_t *ll = NULL, *wide = NULL;
    for (int i = 0; i < st.ip6_count; i++) {
        if (esp_netif_ip6_get_addr_type((esp_ip6_addr_t *)&st.ip6[i]) == ESP_IP6_ADDR_IS_LINK_LOCAL) {
            ll = &st.ip6[i];
        } else if (!wide) {
            wide = &st.ip6[i];
        }
    }
    if (wide) {
        ip6addr_ntoa_r((const ip6_addr_t *)wide, buf, sizeof(buf));
        debug_overlay_printf(3, "IPv6 %s (%s)", buf, net_if_ip6_type_name(wide));
    } else {
        debug_overlay_printf(3, "IPv6 -");
    }
    if (ll) {
        ip6addr_ntoa_r((const ip6_addr_t *)ll, buf, sizeof(buf));
        debug_overlay_printf(4, "LL   %s", buf);
    } else {
        debug_overlay_printf(4, "LL   -");
    }

    if (net_time_is_synced()) {
        int64_t ms = net_time_now_ms();
        time_t sec = ms / 1000;
        struct tm tm;
        gmtime_r(&sec, &tm);
        strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
        debug_overlay_printf(5, "TIME %s UTC%s", buf, net_time_is_agreed() ? "" : " (one source)");
    } else {
        debug_overlay_printf(5, "TIME waiting for a relay");
    }

#if CONFIG_APP_BOOT_TESTS
    debug_overlay_printf(6, "ECHO port %u   answered %lu", CONFIG_APP_NET_TEST_UDP_PORT,
                         (unsigned long)s_echo_count);

    char part[2][32];
    for (int i = 0; i < 2; i++) {
        const ping_target_t *t = &s_targets[i];
        if (!t->enabled) {
            snprintf(part[i], sizeof(part[i]), "%s off", t->name);
        } else if (t->received == 0) {
            snprintf(part[i], sizeof(part[i]), "%s 0/%lu", t->name, (unsigned long)t->sent);
        } else {
            snprintf(part[i], sizeof(part[i]), "%s %lu/%lu %.1fms", t->name,
                     (unsigned long)t->received, (unsigned long)t->sent,
                     t->last_rtt_us / 1000.0);
        }
    }
    debug_overlay_printf(7, "SRV  %s   %s", part[0], part[1]);
#endif
}

/* --- task -------------------------------------------------------------- */

static void net_test_task(void *arg)
{
    bool ready = false;
    int64_t last_log = 0;
    while (1) {
        if (!ready && net_if_is_up()) {
            ready = true;
#if CONFIG_APP_BOOT_TESTS
            if (net_udp_open(CONFIG_APP_NET_TEST_UDP_PORT, on_echo, NULL, &s_echo) != ESP_OK) {
                ESP_LOGE(TAG, "echo port %u not available", CONFIG_APP_NET_TEST_UDP_PORT);
            }
            ping_setup();
            ESP_LOGI(TAG, "network ready, echo on port %u", CONFIG_APP_NET_TEST_UDP_PORT);
#else
            ESP_LOGI(TAG, "network ready");
#endif
            net_if_log_addresses();
        }
#if CONFIG_APP_BOOT_TESTS
        if (ready) {
            ping_send();
        }
#endif
        show_status();

        int64_t now = esp_timer_get_time();
        if (now - last_log > 30 * 1000000LL) {
            last_log = now;
            if (!net_if_is_up()) {
                ESP_LOGW(TAG, "no address yet");
            } else if (!net_time_is_synced()) {
                ESP_LOGW(TAG, "no time from a relay yet");
            } else {
#if CONFIG_APP_BOOT_TESTS
                ESP_LOGI(TAG, "echo %lu, srv v4 %lu/%lu, v6 %lu/%lu",
                         (unsigned long)s_echo_count,
                         (unsigned long)s_targets[0].received, (unsigned long)s_targets[0].sent,
                         (unsigned long)s_targets[1].received, (unsigned long)s_targets[1].sent);
#endif
            }
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

esp_err_t app_net_test_start(void)
{
    esp_err_t err = net_if_start(NULL, NULL);
    if (err != ESP_OK) {
        return err;
    }
    err = net_time_start();
    if (err != ESP_OK) {
        return err;
    }
    BaseType_t ok = xTaskCreate(net_test_task, "net_test", 4096, NULL, 5, NULL);
    return ok == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}
