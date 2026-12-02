/*
 * The doorbell's call: ring, progress, answer and end (Stage 6), and
 * callbacks from an operator, answered at once.
 *
 *   idle --press--> calling --ringing--> rung (yellow) --answer--> talking (green)
 *     ^                ^                   |                        |
 *     |                +---- desk lost ----+------------------------+
 *     +-------------------- end, or no answer in 5 minutes ----------+
 *
 * While calling, `ring` is sent at once and again every 10 s, and on every
 * press, until a desk answers it with `ringing`. A press while offline is
 * kept and sent once the doorbell is registered. If the desk goes while
 * the call is rung or talking, the doorbell rings again, so a desk that
 * comes back picks the same call up.
 *
 * A callback (`call` from a desk) is answered by the doorbell itself:
 * green at once, `answer` back. It also takes over a ring still waiting
 * for an operator. During another call the doorbell answers `end` (busy).
 * If the desk goes during a callback, the call simply ends.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "app_signal.h"

typedef enum {
    CALL_IDLE,
    CALL_CALLING,   /* ring sent, no desk has confirmed it yet */
    CALL_RUNG,      /* a desk confirmed the ring: yellow symbol */
    CALL_TALKING,   /* an operator answered: green symbol */
} call_state_t;

/* Sends one signal text on the outgoing track; returns 0 if queued. */
typedef int (*call_send_fn)(const char *text, size_t len, void *ctx);

void app_call_init(void);

/* The bell button was pressed. Any task. */
void app_call_press(void);

/* From the MoQT task, every tick: `can_send` is true while the doorbell is
 * registered at the relay. */
void app_call_tick(int64_t now_us, bool can_send, call_send_fn send, void *ctx);

/* A signal from the desk. From the MoQT task. */
void app_call_on_signal(const sig_t *s, int64_t now_us);

/* The desk's publication on our incoming track ended, or the session was
 * lost. From the MoQT task. */
void app_call_on_desk_lost(int64_t now_us);

/* A desk joined our incoming track: a waiting ring goes out at once. */
void app_call_on_desk_joined(void);


call_state_t app_call_state(void);

/* The current call's ID (the last one when idle). Any task. */
uint32_t app_call_id(void);
