/* Fuzz stand-in: fixed "random" bytes, so every run of an input is the same
 * and the seeds can name our connection IDs (all 0x5A). */
#pragma once
#include <stddef.h>
#include <stdint.h>
uint32_t esp_random(void);
void esp_fill_random(void *buf, size_t len);
