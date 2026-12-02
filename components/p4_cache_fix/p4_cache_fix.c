/*
 * Workaround for an ESP32-P4 hardware livelock in the L1 data cache.
 *
 * ESP-IDF 6.1 sets the L1 D-cache "undef_op" (preload strategy) to 2. Espressif
 * confirmed that values 1, 2 and 3 can livelock: while one CPU spins on a
 * cacheable address, the other CPU's miss may never complete. At startup CPU1
 * spins waiting for the scheduler while CPU0 fills the main task's stack, which
 * shows up as a "Store access fault" in the ROM memset called from
 * prvInitialiseNewTask, on some boots only. Espressif names 0 as the safest
 * value (esp-idf issue 19369, no official fix yet as of 2026-11-21).
 *
 * This constructor runs on CPU0 after cache_hal_init() and before the main
 * task is created. Remove it once ESP-IDF ships a fix.
 */
#include "esp_log.h"
#include "hal/cache_ll.h"

__attribute__((constructor)) static void p4_cache_fix(void)
{
    cache_ll_preload_set_strategy(CACHE_LL_LEVEL_INT_MEM, CACHE_TYPE_DATA,
                                  CACHE_LL_ID_ALL, CACHE_LL_PRELOAD_UNTIL_FETCH_DONE);
    ESP_EARLY_LOGI("p4_cache_fix", "L1 D-cache undef_op set to 0");
}
