/* Fuzz stand-in for the SHA engine: dc_sha256.c runs on a software SHA-256
 * (fz_crypto.c) with the same digest-state layout. */
#pragma once
#include <stdint.h>
#define SHA2_256 2
void sha_hal_wait_idle(void);
