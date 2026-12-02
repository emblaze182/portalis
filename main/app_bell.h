/*
 * The bell: one trigger for every way to ring. The bell on the
 * screen and the ring button report press and release; the bell rings once
 * it has been held for the `ring_hold_ms` setting (0: at once), once per
 * press, against presses by chance. The screen shows the hold as an arc,
 * whichever was pressed.
 */
#pragma once

typedef enum {
    BELL_SCREEN = 1 << 0,
    BELL_BUTTON = 1 << 1,
} bell_source_t;

void app_bell_init(void);

/* Any task. */
void app_bell_press(bell_source_t src);
void app_bell_release(bell_source_t src);

/* While held and not rung yet: ms held so far, and the hold needed;
 * else -1. Any task. */
int app_bell_held_ms(int *hold_ms);
