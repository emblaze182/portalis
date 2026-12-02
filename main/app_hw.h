/*
 * What is connected, found once at start: one firmware per board
 * (p4-nano, p4-eth) runs with speaker and microphone only, with a camera
 * added, or with a camera and the display. Each part is probed on the
 * board's I2C bus before anything starts it:
 *
 *   display   the 4.3-DSI-TOUCH-A: its backlight controller (0x45) or its
 *             touch controller (0x5D, 0x14)
 *   camera    the OV5647 (0x36) with its chip ID 0x5647
 *   codec     the ES8311 (0x18), speaker and microphone
 *
 * A part plugged in later is found at the next start.
 */
#pragma once

#include <stdbool.h>

/* Probes the parts; before the display, the camera and the voice start. */
void app_hw_detect(void);

bool app_hw_display(void);
bool app_hw_camera(void);
bool app_hw_codec(void);
