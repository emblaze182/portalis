/*
 * UDP endpoint on lwIP's raw API.
 *
 * No socket layer: received datagrams are handed over as lwIP pbufs in the
 * lwIP thread, and sends take the lwIP core lock directly. One endpoint is
 * dual-stack and serves IPv4 and IPv6 on the same port.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "lwip/ip_addr.h"
#include "lwip/pbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct net_udp net_udp_t;

/*
 * Receive callback. Runs in the lwIP thread with the core lock held.
 * The callback owns `p` and must pbuf_free() it. Keep it short; hand longer
 * work to another task. Use net_udp_send_locked() to answer from here.
 */
typedef void (*net_udp_recv_cb_t)(net_udp_t *udp, struct pbuf *p,
                                  const ip_addr_t *src, uint16_t src_port,
                                  void *ctx);

/* Open a dual-stack endpoint on `local_port` (0 = any free port). */
esp_err_t net_udp_open(uint16_t local_port, net_udp_recv_cb_t cb, void *ctx,
                       net_udp_t **out);

void net_udp_close(net_udp_t *udp);

uint16_t net_udp_local_port(const net_udp_t *udp);

/* Send a copy of `data`. Any task; takes the lwIP core lock. */
esp_err_t net_udp_send(net_udp_t *udp, const ip_addr_t *dst, uint16_t dst_port,
                       const void *data, size_t len);

/*
 * Send a pbuf while the core lock is already held, e.g. from the receive
 * callback. Does not free `p`.
 */
esp_err_t net_udp_send_locked(net_udp_t *udp, const ip_addr_t *dst,
                              uint16_t dst_port, struct pbuf *p);

#ifdef __cplusplus
}
#endif
