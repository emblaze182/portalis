/*
 * Voice (Stage 7): microphone and speaker through the ES8311,
 * the esp-sr audio front end (echo cancellation, noise suppression, gain
 * control) and Opus at 16 kHz mono in 20 ms packets.
 *
 * The ES8311 records in stereo: the microphone on the left, the speaker
 * signal (its own DAC, looped back inside the codec) on the right. That is
 * the front end's echo reference ("MR"), exactly in time with the speaker.
 *
 * During a call every 20 ms frame is encoded and sent: no voice detection,
 * no DTX, so no word beginning is ever cut off.
 *
 * The MoQT task takes encoded packets with app_voice_take() and hands
 * received ones to app_voice_play(); both never block.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#define VOICE_PACKET_MAX 160

typedef struct {
    uint64_t seq;               /* counts packets sent */
    uint64_t ts48;              /* capture time on a 48 kHz clock */
    uint16_t len;
    uint8_t data[VOICE_PACKET_MAX];
} voice_packet_t;

typedef struct {
    uint32_t sent, played, lost, late, overruns;
} voice_stats_t;

esp_err_t app_voice_init(void);

/* Voice on during a call, off otherwise. Any task. */
void app_voice_set_active(bool on);

/* The next encoded packet to send, if any. */
bool app_voice_take(voice_packet_t *p);

/* A received Opus packet for the speaker. */
void app_voice_play(uint64_t group, uint64_t ts48, bool has_ts, const uint8_t *data, size_t len);

void app_voice_get_stats(voice_stats_t *s);

/* Plays the short "bing bong" on the speaker once. Any task. */
void app_voice_chime(void);

/* Plays a short beep: the audio is open. Any task. */
void app_voice_beep(void);

/* Speaker volume 0..100 and microphone gain in dB, live. Any task. */
void app_voice_set_levels(int speaker, int mic_db);

/* Plays the attention beep the desk asks for while talking. Any task. */
void app_voice_attention(void);

/* While the bell is held before it rings: an electric bell rings
 * while on, and fades out when off. Any task. */
void app_voice_hold_ring(bool on);

/* The voice front end (echo cancellation, noise suppression, voice
 * detection) runs only while on: from the ring or a test call on, so it has
 * settled when the talk begins (pass 3). Any task. */
void app_voice_set_warm(bool on);
