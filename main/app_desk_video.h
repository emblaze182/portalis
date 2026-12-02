/*
 * Pictures from the desk: the operator's webcam as JPEG
 * frames, 400 x 300 at 4 a second, one object per group on the doorbell's
 * `video-in` track. The P4's JPEG hardware decodes them to RGB565 and the
 * screen shows the newest one between the status text and the debug
 * handle while a call lasts.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t app_desk_video_init(void);

/* A piece of a JPEG object; `offset + n == total` completes it. Called on
 * the MoQT task, never blocks. */
void app_desk_video_part(uint64_t group, size_t total, size_t offset, const uint8_t *d, size_t n);

/* Call over: hide the picture. Any task. */
void app_desk_video_stop(void);

typedef struct {
    uint32_t received, shown, dropped, bad;
    uint32_t bytes;
    uint32_t decode_us;         /* last frame */
} desk_video_stats_t;

void app_desk_video_get_stats(desk_video_stats_t *s);
