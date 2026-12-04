/*
 * net_if on the ESP32-P4's internal EMAC with the IP101 PHY of the P4-NANO.
 * RMII data and clock pins are the ESP-IDF defaults for the P4, which match
 * the board (clock in on GPIO 50).
 */
#include <string.h>
#include "net_if.h"
#include "esp_check.h"
#include "esp_event.h"
#include "esp_eth.h"
#include "esp_eth_phy_ip101.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "freertos/event_groups.h"
#include "sdkconfig.h"

static const char *TAG = "net_if";

#define BIT_LINK BIT0
#define BIT_IP4  BIT1
#define BIT_IP6  BIT2

static esp_netif_t *s_netif;
static esp_eth_handle_t s_eth;
static EventGroupHandle_t s_bits;
static net_if_event_cb_t s_cb;
static void *s_cb_ctx;

const char *net_if_ip6_type_name(const esp_ip6_addr_t *a)
{
    switch (esp_netif_ip6_get_addr_type((esp_ip6_addr_t *)a)) {
    case ESP_IP6_ADDR_IS_LINK_LOCAL:   return "link-local";
    case ESP_IP6_ADDR_IS_UNIQUE_LOCAL: return "ULA";
    case ESP_IP6_ADDR_IS_GLOBAL:       return "global";
    default:                           return "other";
    }
}

static void notify(net_if_event_t ev)
{
    if (s_cb) {
        s_cb(ev, s_cb_ctx);
    }
}

static void on_eth_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    switch (id) {
    case ETHERNET_EVENT_CONNECTED: {
        uint8_t mac[6];
        esp_eth_ioctl(s_eth, ETH_CMD_G_MAC_ADDR, mac);
        ESP_LOGI(TAG, "link up, MAC %02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        xEventGroupSetBits(s_bits, BIT_LINK);
        /* Link-local must be created after the link is up; SLAAC follows. */
        esp_err_t err = esp_netif_create_ip6_linklocal(s_netif);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "IPv6 link-local failed: %s", esp_err_to_name(err));
        }
        notify(NET_IF_EVENT_LINK_UP);
        break;
    }
    case ETHERNET_EVENT_DISCONNECTED:
        ESP_LOGW(TAG, "link down");
        xEventGroupClearBits(s_bits, BIT_LINK | BIT_IP4 | BIT_IP6);
        notify(NET_IF_EVENT_LINK_DOWN);
        break;
    default:
        break;
    }
}

static void on_ip_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    switch (id) {
    case IP_EVENT_ETH_GOT_IP: {
        const ip_event_got_ip_t *e = data;
        if (e->esp_netif != s_netif) {
            return;
        }
        ESP_LOGI(TAG, "IPv4 " IPSTR "/" IPSTR " gw " IPSTR,
                 IP2STR(&e->ip_info.ip), IP2STR(&e->ip_info.netmask),
                 IP2STR(&e->ip_info.gw));
        xEventGroupSetBits(s_bits, BIT_IP4);
        notify(NET_IF_EVENT_GOT_IP4);
        break;
    }
    case IP_EVENT_ETH_LOST_IP:
        ESP_LOGW(TAG, "IPv4 lost");
        xEventGroupClearBits(s_bits, BIT_IP4);
        notify(NET_IF_EVENT_LOST_IP4);
        break;
    case IP_EVENT_GOT_IP6: {
        const ip_event_got_ip6_t *e = data;
        if (e->esp_netif != s_netif) {
            return;
        }
        ESP_LOGI(TAG, "IPv6 " IPV6STR " (%s)", IPV62STR(e->ip6_info.ip),
                 net_if_ip6_type_name(&e->ip6_info.ip));
        /* Up only with an address that reaches past the link: a link-local
         * one alone (before DHCP or SLAAC) reaches no server. */
        esp_ip6_addr_type_t t = esp_netif_ip6_get_addr_type(&e->ip6_info.ip);
        if (t == ESP_IP6_ADDR_IS_GLOBAL || t == ESP_IP6_ADDR_IS_UNIQUE_LOCAL) xEventGroupSetBits(s_bits, BIT_IP6);
        notify(NET_IF_EVENT_GOT_IP6);
        break;
    }
    default:
        break;
    }
}

esp_err_t net_if_start(net_if_event_cb_t cb, void *ctx)
{
    ESP_RETURN_ON_FALSE(s_netif == NULL, ESP_ERR_INVALID_STATE, TAG, "already started");
    s_cb = cb;
    s_cb_ctx = ctx;
    s_bits = xEventGroupCreate();
    ESP_RETURN_ON_FALSE(s_bits, ESP_ERR_NO_MEM, TAG, "no memory");

    ESP_RETURN_ON_ERROR(esp_netif_init(), TAG, "netif init");
    esp_err_t err = esp_event_loop_create_default();
    ESP_RETURN_ON_FALSE(err == ESP_OK || err == ESP_ERR_INVALID_STATE, err, TAG,
                        "event loop");

    esp_netif_config_t netif_cfg = ESP_NETIF_DEFAULT_ETH();
    s_netif = esp_netif_new(&netif_cfg);
    ESP_RETURN_ON_FALSE(s_netif, ESP_FAIL, TAG, "netif create");
    esp_netif_set_hostname(s_netif, CONFIG_NET_HOSTNAME);

    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    eth_esp32_emac_config_t emac_cfg = ETH_ESP32_EMAC_DEFAULT_CONFIG();
    emac_cfg.smi_gpio.mdc_num = CONFIG_NET_ETH_MDC_GPIO;
    emac_cfg.smi_gpio.mdio_num = CONFIG_NET_ETH_MDIO_GPIO;
    esp_eth_mac_t *mac = esp_eth_mac_new_esp32(&emac_cfg, &mac_cfg);
    ESP_RETURN_ON_FALSE(mac, ESP_FAIL, TAG, "EMAC create");

    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    phy_cfg.phy_addr = CONFIG_NET_ETH_PHY_ADDR;
    phy_cfg.reset_gpio_num = CONFIG_NET_ETH_PHY_RST_GPIO;
    esp_eth_phy_t *phy = esp_eth_phy_new_ip101(&phy_cfg);
    ESP_RETURN_ON_FALSE(phy, ESP_FAIL, TAG, "PHY create");

    esp_eth_config_t eth_cfg = ETH_DEFAULT_CONFIG(mac, phy);
    ESP_RETURN_ON_ERROR(esp_eth_driver_install(&eth_cfg, &s_eth), TAG, "driver install");
    ESP_RETURN_ON_ERROR(esp_netif_attach(s_netif, esp_eth_new_netif_glue(s_eth)), TAG,
                        "netif attach");

#if CONFIG_NET_TEST_NO_IPV4
    esp_netif_dhcpc_stop(s_netif);
    ESP_LOGW(TAG, "test: no IPv4 (DHCPv4 off)");
#endif
    ESP_RETURN_ON_ERROR(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID,
                                                   on_eth_event, NULL), TAG, "eth events");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID,
                                                   on_ip_event, NULL), TAG, "ip events");

    ESP_RETURN_ON_ERROR(esp_eth_start(s_eth), TAG, "eth start");
    ESP_LOGI(TAG, "Ethernet started (IP101, PHY addr %d)", CONFIG_NET_ETH_PHY_ADDR);
    return ESP_OK;
}

bool net_if_is_up(void)
{
    if (!s_bits) {
        return false;
    }
    EventBits_t b = xEventGroupGetBits(s_bits);
    return (b & BIT_LINK) && (b & (BIT_IP4 | BIT_IP6));
}

esp_err_t net_if_wait_up(TickType_t timeout)
{
    ESP_RETURN_ON_FALSE(s_bits, ESP_ERR_INVALID_STATE, TAG, "not started");
    TickType_t start = xTaskGetTickCount();
    while (!net_if_is_up()) {
        TickType_t waited = xTaskGetTickCount() - start;
        if (waited >= timeout) {
            return ESP_ERR_TIMEOUT;
        }
        xEventGroupWaitBits(s_bits, BIT_IP4 | BIT_IP6, pdFALSE, pdFALSE,
                            timeout - waited);
    }
    return ESP_OK;
}

void net_if_log_addresses(void)
{
    if (!s_netif) {
        ESP_LOGI(TAG, "not started");
        return;
    }
    EventBits_t b = xEventGroupGetBits(s_bits);
    ESP_LOGI(TAG, "link %s", (b & BIT_LINK) ? "up" : "down");

    esp_netif_ip_info_t ip4;
    if (esp_netif_get_ip_info(s_netif, &ip4) == ESP_OK && ip4.ip.addr != 0) {
        ESP_LOGI(TAG, "  IPv4 " IPSTR, IP2STR(&ip4.ip));
    }
    esp_ip6_addr_t ip6[CONFIG_LWIP_IPV6_NUM_ADDRESSES];
    int n = esp_netif_get_all_ip6(s_netif, ip6);
    for (int i = 0; i < n; i++) {
        ESP_LOGI(TAG, "  IPv6 " IPV6STR, IPV62STR(ip6[i]));
    }
}

esp_netif_t *net_if_netif(void)
{
    return s_netif;
}

void net_if_get_status(net_if_status_t *st)
{
    memset(st, 0, sizeof(*st));
    if (!s_netif) {
        return;
    }
    st->link_up = (xEventGroupGetBits(s_bits) & BIT_LINK) != 0;
    esp_eth_ioctl(s_eth, ETH_CMD_G_MAC_ADDR, st->mac);
    esp_netif_ip_info_t ip4;
    if (esp_netif_get_ip_info(s_netif, &ip4) == ESP_OK) {
        st->ip4 = ip4.ip;
    }
    st->ip6_count = esp_netif_get_all_ip6(s_netif, st->ip6);
}

bool net_if_has_ip6(bool ula_ok)
{
    net_if_status_t st;
    net_if_get_status(&st);
    for (int i = 0; st.link_up && i < st.ip6_count; i++) {
        esp_ip6_addr_type_t t = esp_netif_ip6_get_addr_type(&st.ip6[i]);
        if (t == ESP_IP6_ADDR_IS_GLOBAL || (ula_ok && t == ESP_IP6_ADDR_IS_UNIQUE_LOCAL)) return true;
    }
    return false;
}
