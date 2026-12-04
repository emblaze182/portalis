/*
 * Network interface of the doorbell.
 *
 * One small interface in front of the link layer, so the rest of the
 * firmware (QUIC, MoQT) never depends on Ethernet itself. Today the only
 * implementation is the P4's internal EMAC with the IP101 PHY; Wi-Fi can be
 * added behind the same functions later.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_netif.h"
#include "freertos/FreeRTOS.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NET_IF_EVENT_LINK_UP,
    NET_IF_EVENT_LINK_DOWN,
    NET_IF_EVENT_GOT_IP4,
    NET_IF_EVENT_LOST_IP4,
    NET_IF_EVENT_GOT_IP6,
} net_if_event_t;

/* Called from the default event loop task. Keep it short. */
typedef void (*net_if_event_cb_t)(net_if_event_t event, void *ctx);

/*
 * Bring the interface up: link, DHCPv4, IPv6 link-local and SLAAC.
 * Returns once the driver is started; addresses arrive later as events.
 * `cb` may be NULL.
 */
esp_err_t net_if_start(net_if_event_cb_t cb, void *ctx);

/* True while the link is up and at least one usable address exists: IPv4,
 * or a global or unique local IPv6 address (link-local alone is not). */
bool net_if_is_up(void);

/* Wait until net_if_is_up(). */
esp_err_t net_if_wait_up(TickType_t timeout);

/* Log the link state and all current addresses. */
void net_if_log_addresses(void);

/* The underlying esp_netif. NULL before start. */
esp_netif_t *net_if_netif(void);

/* "link-local", "ULA", "global" or "other". */
const char *net_if_ip6_type_name(const esp_ip6_addr_t *addr);

typedef struct {
    bool link_up;
    uint8_t mac[6];
    esp_ip4_addr_t ip4;              /* 0 if none */
    int ip6_count;
    esp_ip6_addr_t ip6[CONFIG_LWIP_IPV6_NUM_ADDRESSES];
} net_if_status_t;

/* Snapshot of link and addresses, for status displays. */
void net_if_get_status(net_if_status_t *st);

/* True while the link is up and a global IPv6 address is assigned, or,
 * with `ula_ok`, a unique local one (fc00::/7, for servers on the LAN). */
bool net_if_has_ip6(bool ula_ok);

#ifdef __cplusplus
}
#endif
