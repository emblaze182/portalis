#include <stdlib.h>
#include <string.h>
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "net_udp.h"
#include "qc_driver.h"

static const char *TAG = "qc_drv";

#define RXQ_LEN 32
/* Packets sent in one step at most, then the received ones are read.
 * More than a full window (64 KB) of 1452-byte packets. */
#define SEND_BURST 64
/* A wait that took less than SLEPT_US did not sleep; after BUSY_MAX_US of
 * such, the task gives its core away for one tick. */
#define SLEPT_US    200
#define BUSY_MAX_US (20 * 1000LL)

typedef struct {
    uint16_t len;
    uint8_t data[1500];
} rx_item_t;

struct qc_drv {
    const qc_driver_config_t *cfg;
    QueueHandle_t q;
    TaskHandle_t task;           /* woken by every datagram */
    uint32_t dropped;
    uint32_t test_dropped;       /* sends dropped by test_drop_above */
    rx_item_t *item;
    uint8_t *out;
    net_udp_t *udp;
    qc_conn_t *c;
};

static void send_out(qc_drv_t *d, const uint8_t *out, size_t n)
{
    if (d->cfg->test_drop_above && n > d->cfg->test_drop_above) {
        d->test_dropped++;
        return;
    }
    net_udp_send(d->udp, &d->cfg->server, d->cfg->port, out, n);
}

/* lwIP thread: copy the datagram and hand it to the connection's task. */
static void on_udp(net_udp_t *udp, struct pbuf *p, const ip_addr_t *src, uint16_t port, void *ctx)
{
    qc_drv_t *d = ctx;
    static rx_item_t item;
    if (p->tot_len <= sizeof(item.data)) {
        item.len = pbuf_copy_partial(p, item.data, p->tot_len, 0);
        if (xQueueSend(d->q, &item, 0) != pdTRUE) {
            d->dropped++;
        }
        xTaskNotifyGive(d->task);
    }
    pbuf_free(p);
}

void qc_drv_free(qc_drv_t *d, qc_stats_t *stats)
{
    if (!d) return;
    if (d->dropped) ESP_LOGW(TAG, "%lu datagrams dropped (queue full)", (unsigned long)d->dropped);
    if (d->test_dropped) {
        ESP_LOGW(TAG, "test: %lu packets over %u bytes not sent", (unsigned long)d->test_dropped,
                 d->cfg->test_drop_above);
    }
    if (d->c && stats) qc_get_stats(d->c, stats);
    if (d->udp) net_udp_close(d->udp);         /* no more datagrams for us after this */
    qc_conn_free(d->c);
    free(d->item);
    free(d->out);
    if (d->q) vQueueDeleteWithCaps(d->q);
    free(d);
}

qc_drv_t *qc_drv_open(const qc_driver_config_t *cfg)
{
    qc_drv_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->cfg = cfg;
    d->task = xTaskGetCurrentTaskHandle();
    d->q = xQueueCreateWithCaps(RXQ_LEN, sizeof(rx_item_t), MALLOC_CAP_SPIRAM);
    d->item = heap_caps_malloc(sizeof(rx_item_t), MALLOC_CAP_DEFAULT);
    d->out = heap_caps_malloc(QC_MAX_PACKET, MALLOC_CAP_DEFAULT);
    if (!d->q || !d->item || !d->out || net_udp_open(0, on_udp, d, &d->udp) != ESP_OK) {
        ESP_LOGE(TAG, "no resources");
        qc_drv_free(d, NULL);
        return NULL;
    }
    d->c = qc_conn_new(&cfg->qc, esp_timer_get_time());
    if (!d->c) {
        ESP_LOGE(TAG, "connection setup failed");
        qc_drv_free(d, NULL);
        return NULL;
    }
    return d;
}

qc_conn_t *qc_drv_conn(qc_drv_t *d)
{
    return d->c;
}

bool qc_drv_step(qc_drv_t *d, uint64_t *next_us)
{
    qc_conn_t *c = d->c;
    while (xQueueReceive(d->q, d->item, 0) == pdTRUE) {
        qc_recv(c, d->item->data, d->item->len, esp_timer_get_time());
    }
    uint64_t now = esp_timer_get_time();
    if (now >= qc_next_timeout(c)) qc_on_timeout(c, now);
    if (!qc_is_closed(c) && d->cfg->tick && !d->cfg->tick(c, d->cfg->tick_ctx) && !qc_is_closed(c)) {
        qc_close(c, 0, "done");
    }
    now = esp_timer_get_time();
    size_t n;
    int sent = 0;
    /* At most SEND_BURST packets, then received packets are read first:
     * the acknowledgements that free the window wait there. */
    while (sent < SEND_BURST && (n = qc_send(c, d->out, QC_MAX_PACKET, now)) > 0) {
        send_out(d, d->out, n);                         /* a CONNECTION_CLOSE too */
        sent++;
    }
    if (qc_is_closed(c)) return false;
    if (sent == SEND_BURST) {                           /* more to send: no wait */
        *next_us = now;
        return true;
    }
    uint64_t next = qc_next_timeout(c);
    uint64_t tick = now + (uint64_t)(d->cfg->tick_ms ? d->cfg->tick_ms : 100) * 1000;
    if (tick < next) next = tick;
    if (next < *next_us) *next_us = next;
    return true;
}

/* The task kept its core without sleeping since then; 0: it slept. */
static int64_t s_busy_since;

void qc_drv_wait(uint64_t until_us)
{
    uint64_t now = esp_timer_get_time();
    TickType_t wait = until_us > now ? pdMS_TO_TICKS((until_us - now + 999) / 1000) : 0;
    ulTaskNotifyTake(pdTRUE, wait);
    /* With more to send, or datagrams coming as fast as they are read, the
     * wait returns at once, and the tasks below ours on this core never run:
     * in the soak a backlog after heavy loss kept the core 5 s, and the task
     * watchdog fired. After BUSY_MAX_US without sleeping, one tick. */
    int64_t after = esp_timer_get_time();
    if (after - (int64_t)now >= SLEPT_US) {
        s_busy_since = 0;
    } else if (!s_busy_since) {
        s_busy_since = after;
    } else if (after - s_busy_since >= BUSY_MAX_US) {
        vTaskDelay(1);
        s_busy_since = 0;
    }
}

int qc_driver_run(const qc_driver_config_t *cfg, qc_stats_t *stats)
{
    qc_drv_t *d = qc_drv_open(cfg);
    if (!d) return -1;
    uint64_t next = UINT64_MAX;
    while (qc_drv_step(d, &next)) {
        qc_drv_wait(next);
        next = UINT64_MAX;
    }
    qc_drv_free(d, stats);
    return 0;
}
