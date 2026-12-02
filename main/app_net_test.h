#pragma once
#include "esp_err.h"

/* Start the network, time sync and the Stage 1 UDP echo test. */
esp_err_t app_net_test_start(void);
