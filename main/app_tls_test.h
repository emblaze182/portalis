#pragma once

/* The Stage 2 TLS and Stage 3 QUIC tests against tools/devtest, run once
 * the identity is ready; only with CONFIG_APP_BOOT_TESTS (else a note on
 * the debug panel). From app_session's task. */
void app_tls_test_run(void);
