/*
 * net_udp on lwIP's raw UDP API. Requires CONFIG_LWIP_TCPIP_CORE_LOCKING so
 * other tasks can call lwIP directly under the core lock instead of posting
 * messages to the lwIP thread.
 */
#include <stdlib.h>
#include <string.h>
#include "net_udp.h"
#include "esp_check.h"
#include "esp_log.h"
#include "lwip/tcpip.h"
#include "lwip/udp.h"

#if !LWIP_TCPIP_CORE_LOCKING
#error "net_udp needs CONFIG_LWIP_TCPIP_CORE_LOCKING=y"
#endif

static const char *TAG = "net_udp";

struct net_udp {
    struct udp_pcb *pcb;
    net_udp_recv_cb_t cb;
    void *ctx;
};

static esp_err_t from_lwip(err_t e)
{
    switch (e) {
    case ERR_OK:    return ESP_OK;
    case ERR_MEM:
    case ERR_BUF:   return ESP_ERR_NO_MEM;
    case ERR_RTE:   return ESP_ERR_NOT_FOUND;   /* no route to host */
    case ERR_USE:   return ESP_ERR_INVALID_STATE;
    case ERR_VAL:
    case ERR_ARG:   return ESP_ERR_INVALID_ARG;
    default:        return ESP_FAIL;
    }
}

static void on_recv(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                    const ip_addr_t *addr, u16_t port)
{
    net_udp_t *udp = arg;
    if (udp->cb) {
        udp->cb(udp, p, addr, port, udp->ctx);
    } else {
        pbuf_free(p);
    }
}

esp_err_t net_udp_open(uint16_t local_port, net_udp_recv_cb_t cb, void *ctx,
                       net_udp_t **out)
{
    ESP_RETURN_ON_FALSE(out, ESP_ERR_INVALID_ARG, TAG, "out is NULL");
    net_udp_t *udp = calloc(1, sizeof(*udp));
    ESP_RETURN_ON_FALSE(udp, ESP_ERR_NO_MEM, TAG, "no memory");
    udp->cb = cb;
    udp->ctx = ctx;

    esp_err_t ret = ESP_OK;
    LOCK_TCPIP_CORE();
    udp->pcb = udp_new_ip_type(IPADDR_TYPE_ANY);
    if (!udp->pcb) {
        ret = ESP_ERR_NO_MEM;
    } else {
        err_t e = udp_bind(udp->pcb, IP_ANY_TYPE, local_port);
        if (e != ERR_OK) {
            udp_remove(udp->pcb);
            udp->pcb = NULL;
            ret = from_lwip(e);
        } else {
            udp_recv(udp->pcb, on_recv, udp);
        }
    }
    UNLOCK_TCPIP_CORE();

    if (ret != ESP_OK) {
        free(udp);
        ESP_LOGE(TAG, "open port %u failed: %s", local_port, esp_err_to_name(ret));
        return ret;
    }
    *out = udp;
    return ESP_OK;
}

void net_udp_close(net_udp_t *udp)
{
    if (!udp) {
        return;
    }
    LOCK_TCPIP_CORE();
    udp_remove(udp->pcb);
    UNLOCK_TCPIP_CORE();
    free(udp);
}

uint16_t net_udp_local_port(const net_udp_t *udp)
{
    return udp ? udp->pcb->local_port : 0;
}

esp_err_t net_udp_send_locked(net_udp_t *udp, const ip_addr_t *dst,
                              uint16_t dst_port, struct pbuf *p)
{
    return from_lwip(udp_sendto(udp->pcb, p, dst, dst_port));
}

esp_err_t net_udp_send(net_udp_t *udp, const ip_addr_t *dst, uint16_t dst_port,
                       const void *data, size_t len)
{
    ESP_RETURN_ON_FALSE(udp && dst && (data || len == 0) && len <= 0xFFFF,
                        ESP_ERR_INVALID_ARG, TAG, "bad args");
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)len, PBUF_RAM);
    if (!p) {
        return ESP_ERR_NO_MEM;
    }
    memcpy(p->payload, data, len);
    LOCK_TCPIP_CORE();
    err_t e = udp_sendto(udp->pcb, p, dst, dst_port);
    UNLOCK_TCPIP_CORE();
    pbuf_free(p);
    return from_lwip(e);
}
