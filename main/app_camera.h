/*
 * Video (Stage 8): the OV5647 at 1280 x 960 (its full field with 2x2
 * binning, Bayer GBRG) and 15 fps; the ISP's YUV420 goes straight
 * into the hardware H.264 encoder, every frame (about 25 ms each), with a
 * bit rate the MoQT task adapts between 2.5 and 10 Mbit/s.
 *
 * Encoded frames wait in a short queue for the MoQT task, which sends one
 * group per keyframe interval on its own subgroup stream. The camera runs
 * all the time (the ISP's exposure stays settled); frames are encoded only
 * while video is active.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

typedef struct {
    uint8_t *data;              /* Annex B access unit; free with app_camera_free() */
    size_t len;
    bool key;                   /* IDR, with SPS and PPS before it */
    uint64_t ts48;              /* capture time on a 48 kHz clock */
} video_frame_t;

typedef struct {
    uint32_t captured, encoded, keys, dropped;
    uint32_t bytes;
} video_stats_t;

esp_err_t app_camera_init(void);

/* Encode while on. Any task. */
void app_camera_set_active(bool on);

/* Target bit rate in bit/s; applied between two frames. Any task. */
void app_camera_set_bitrate(uint32_t bps);

/* The next encoded frame, if any. */
bool app_camera_take(video_frame_t *f);
void app_camera_free(video_frame_t *f);

void app_camera_get_stats(video_stats_t *s);
