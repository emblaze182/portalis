/*
 * The TLS 1.3 client (components/tls13/tls13_client.c) against a server
 * that sends anything. Records: kind % 3 picks the level (Initial,
 * Handshake, application), the data is handshake bytes at that level.
 */
#include <string.h>
#include "fz_common.h"
#include "tls13.h"

static void on_secret(void *ctx, tls13_level_t level, bool write, const uint8_t secret[32])
{
    (void)ctx; (void)level; (void)write; (void)secret;
}

static int tickets;
static void on_ticket(void *ctx, const tls13_ticket_t *t)
{
    (void)ctx;
    tickets += t->ticket_len > 0;
}

static const uint8_t KEY[32] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const uint8_t tp[] = { 0x01, 0x02, 0x75, 0x30 };
    size_t ca_len;
    const uint8_t *ca = fz_ca(&ca_len);
    static const uint8_t own_cert[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };   /* sent as is, not read */
    tls13_config_t cfg = {
        .server_name = FZ_SERVER_NAME, .server_cn = FZ_SERVER_NAME, .server_old_name = "old.fuzz.relay-net",
        .alpn = FZ_ALPN, .ca_der = ca, .ca_len = ca_len,
        .cert_der = own_cert, .cert_len = sizeof(own_cert), .key = KEY,
        .transport_params = tp, .transport_params_len = sizeof(tp),
        .now_ms = FZ_NOW_MS,
        .cb = { .secret = on_secret, .ticket = on_ticket },
    };
    tls13_client_t *c = tls13_client_new(&cfg);
    if (!c) return 0;
    static const tls13_level_t levels[] = { TLS13_LEVEL_INITIAL, TLS13_LEVEL_HANDSHAKE, TLS13_LEVEL_APP };
    fz_in_t in = { data, size, 0 };
    uint8_t kind;
    const uint8_t *d;
    size_t n;
    tickets = 0;
    while (fz_next(&in, &kind, &d, &n)) {
        tls13_client_input(c, levels[kind % 3], d, n);
        for (int i = 0; i < 3; i++) {              /* take what it wants to send */
            const uint8_t *out;
            size_t k = tls13_client_output(c, levels[i], &out);
            if (k) tls13_client_sent(c, levels[i], k);
        }
    }
    if (fz_verbose()) {
        size_t plen = 0;
        tls13_client_peer_params(c, &plen);
        printf("tls: done %d, alert %d (%s), peer CN \"%s\", transport parameters %zu bytes, tickets %d\n",
               tls13_client_done(c), tls13_client_alert(c),
               tls13_client_error(c) ? tls13_client_error(c) : "", tls13_client_peer_cn(c) ? tls13_client_peer_cn(c) : "",
               plen, tickets);
    }
    tls13_client_free(c);
    return 0;
}
