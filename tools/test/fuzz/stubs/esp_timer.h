/* Fuzz stand-in: a clock the harness moves (fz_now_us). */
#pragma once
#include <stdint.h>
extern int64_t fz_now_us;
static inline int64_t esp_timer_get_time(void) { return fz_now_us; }
