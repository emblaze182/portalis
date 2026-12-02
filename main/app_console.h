/*
 * Settings over the serial console, on the USB port (USB Serial/JTAG,
 * as on the ESP32-P4-ETH) and on UART0 (the CH343 port of the P4-NANO):
 *
 *   settings                     prints the settings as JSON
 *   settings set {"speaker":80}  changes the fields given, prints the result
 *   restart                      restarts the doorbell, not during a call
 *                                (for settings that apply at start)
 */
#pragma once

#include "esp_err.h"

esp_err_t app_console_init(void);
