/*
 * TLS 1.3 client for QUIC (RFC 8446, RFC 9001), one fixed profile:
 *
 *   TLS_AES_128_GCM_SHA256, ECDHE secp256r1, ECDSA secp256r1 with SHA-256,
 *   client certificate when the server asks, resumption with tickets
 *   (psk_dhe_ke), no 0-RTT, no HelloRetryRequest.
 *
 * Sans-I/O: the caller (QUIC) feeds handshake bytes per encryption level
 * and sends what the client produces per level. Traffic secrets are handed
 * out by callback; QUIC derives its packet keys from them. No TLS records.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    TLS13_LEVEL_INITIAL = 0,
    TLS13_LEVEL_HANDSHAKE = 2,
    TLS13_LEVEL_APP = 3,
} tls13_level_t;

#define TLS13_LEVELS 4

/* A ticket from the server, kept to resume the next connection. */
typedef struct {
    uint8_t psk[32];
    uint8_t ticket[1536];
    uint16_t ticket_len;
    uint32_t age_add;
    uint32_t lifetime_s;
    int64_t received_ms;     /* wall clock when received */
    char server_name[64];
} tls13_ticket_t;

typedef struct {
    /* A new traffic secret. `write` is the client-to-server direction. */
    void (*secret)(void *ctx, tls13_level_t level, bool write, const uint8_t secret[32]);
    /* A ticket arrived (after the handshake). Optional. */
    void (*ticket)(void *ctx, const tls13_ticket_t *ticket);
    void *ctx;
} tls13_callbacks_t;

typedef struct {
    const char *server_name;              /* SNI, checked against the certificate's DNS names */
    const char *server_cn;                /* if set, the certificate's CN must equal it */
    const char *server_old_name;          /* if set, also accepted as DNS name and CN together */
    const char *server_cn_suffix;         /* if set, instead of server_name and server_cn: any
                                           * CN ending in it that is also a DNS name of the
                                           * certificate (a server found by DNS, of a role) */
    const char *alpn;                     /* e.g. "moqt-18" */
    const uint8_t *ca_der;                /* the issuer that signs servers and devices */
    size_t ca_len;
    const uint8_t *cert_der;              /* our certificate, sent when asked; may be NULL */
    size_t cert_len;
    const uint8_t *key;                   /* our P-256 private key, 32 bytes big-endian */
    const uint8_t *transport_params;      /* QUIC transport parameters, opaque here */
    size_t transport_params_len;
    int64_t now_ms;                       /* wall clock, for certificate validity and ticket age */
    bool now_is_floor;                    /* now_ms is only a time the clock is past: check certificate ends only */
    const tls13_ticket_t *resume;         /* resume with this ticket, or NULL */
    tls13_callbacks_t cb;
} tls13_config_t;

typedef struct tls13_client tls13_client_t;

/* Create a client and produce the ClientHello (INITIAL level). NULL on error. */
tls13_client_t *tls13_client_new(const tls13_config_t *cfg);
void tls13_client_free(tls13_client_t *c);

/*
 * Feed handshake bytes received at `level`, in order (QUIC CRYPTO frames,
 * already reassembled by offset). Returns 0, or a TLS alert number (> 0)
 * on failure; QUIC closes with CRYPTO_ERROR 0x100 + alert.
 */
int tls13_client_input(tls13_client_t *c, tls13_level_t level, const uint8_t *data, size_t len);

/* Bytes waiting to be sent at `level`. Call tls13_client_sent() when taken. */
size_t tls13_client_output(tls13_client_t *c, tls13_level_t level, const uint8_t **data);
void tls13_client_sent(tls13_client_t *c, tls13_level_t level, size_t len);

bool tls13_client_done(const tls13_client_t *c);     /* handshake complete */
bool tls13_client_resumed(const tls13_client_t *c);  /* the server accepted our ticket */
int tls13_client_alert(const tls13_client_t *c);     /* last alert, 0 if none */
const char *tls13_client_error(const tls13_client_t *c);

/* The server's transport parameters (from EncryptedExtensions). */
const uint8_t *tls13_client_peer_params(const tls13_client_t *c, size_t *len);
/* The server certificate's CN, "" when resumed. */
const char *tls13_client_peer_cn(const tls13_client_t *c);

/* TLS alert numbers used here. */
enum {
    TLS13_ALERT_UNEXPECTED_MESSAGE = 10,
    TLS13_ALERT_HANDSHAKE_FAILURE = 40,
    TLS13_ALERT_BAD_CERTIFICATE = 42,
    TLS13_ALERT_CERTIFICATE_EXPIRED = 45,
    TLS13_ALERT_ILLEGAL_PARAMETER = 47,
    TLS13_ALERT_UNKNOWN_CA = 48,
    TLS13_ALERT_DECODE_ERROR = 50,
    TLS13_ALERT_DECRYPT_ERROR = 51,
    TLS13_ALERT_INTERNAL_ERROR = 80,
    TLS13_ALERT_MISSING_EXTENSION = 109,
    TLS13_ALERT_NO_APPLICATION_PROTOCOL = 120,
};

#ifdef __cplusplus
}
#endif
