#pragma once
#include "esp_err.h"

/* Starts the session task: identity, boot tests if built in, then the MoQT
 * session with the relay, for good. */
esp_err_t app_session_start(void);
