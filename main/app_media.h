/*
 * What a call sends and takes. The caller's
 * first message (`ring`, a desk's `call`) and the `answer` carry one line of
 * JSON after the call ID:
 *
 *   {"v":1,"send":{"audio":"opus/16000/1","video":"avc1.42E01F/1280x960/15/10000"},
 *    "take":{"audio":["opus/16000/1"],"video":["jpeg/800x480/15"]}}
 *
 * Ours follows what was found at start: video sent only with a
 * camera, pictures taken only with a display. Each side sends what the other
 * side takes; a side that sent no description is taken to be today's desk.
 * `get media` is answered with `media <description>` (no call ID), for a
 * desk that wants to know without a call.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Our description; returns its length, 0 if `cap` is too small. */
size_t app_media_desc(char *out, size_t cap);

/* A signal from the desk: if it is `answer <call> {...}` or `call <call>
 * {...}`, its description is kept for that call. From the MoQT task. */
void app_media_on_signal(const uint8_t *d, size_t n);

/* In the current call (app_call_id): send our video? A camera, and the
 * desk takes H.264 or did not say. */
bool app_media_video_out(void);

/* In the current call: take the desk's pictures? A display, and the desk
 * sends JPEG or did not say. */
bool app_media_video_in(void);

/* In the current call: did the desk say it sends voice? A desk that
 * sent no description promised nothing: false. Not a watchdog: the doorbell
 * has no media timeout. */
bool app_media_voice_in(void);
