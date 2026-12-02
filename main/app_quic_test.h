#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *key;          /* 32-byte P-256 private key */
    const uint8_t *cert;
    size_t cert_len;
    const uint8_t *ca;
    size_t ca_len;
} app_quic_identity_t;

/* Stage 3 QUIC tests; blocks for about 40 s. Run on a task with >= 16 KB stack. */
void app_quic_test_run(const app_quic_identity_t *id);
