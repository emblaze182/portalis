#pragma once
#include <stdbool.h>
#include <stdint.h>
void esp_sha_acquire_hardware(void);
void esp_sha_release_hardware(void);
void esp_sha_set_mode(int mode);
void esp_sha_write_digest_state(int mode, void *state);
void esp_sha_read_digest_state(int mode, void *state);
void esp_sha_block(int mode, const void *block, bool first);
