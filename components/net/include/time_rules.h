/*
 * The doorbell's wall clock from its servers, without SNTP: the rules, kept
 * free of the chip so they are checked on the computer
 * (tools/test/host/test_time.c). net_time.c keeps one of these and the
 * floor in flash.
 *
 *  - A source is a server that says its time: a relay in its SETUP, a
 *    director in its answer. Each is named by its certificate name, so the
 *    cores of one relay server are one source.
 *  - Every time offered sets the clock.
 *  - The floor rises only to a time two sources agreed on, within 5 s and
 *    the drift since the first of them (50 ppm). The doorbell's own clock
 *    is a source too while it runs from an agreed time; after a restart it
 *    is not, until two sources agree again.
 *  - Until the clock runs from an agreed time, certificates are checked
 *    against the floor, and only for their end.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TR_AGREE_MS      5000      /* two times agree within this */
#define TR_DRIFT_PPM     50        /* plus this much of the time between them */
#define TR_SOURCE_MAX    96

typedef struct {
    int64_t floor_ms;              /* the last agreed time, or the build time */
    bool set;                      /* the clock was set since start */
    bool agreed;                   /* it runs from an agreed time */
    int64_t offset_ms;             /* wall clock = uptime + offset */
    int64_t set_up_ms;             /* uptime when it was last set */
    /* the last time offered that is not agreed yet */
    bool have_last;
    char last_source[TR_SOURCE_MAX];
    int64_t last_wall_ms, last_up_ms;
} time_rules_t;

/* What tr_offer() changed. */
#define TR_FLOOR_RAISED  1         /* save the floor */
#define TR_NOW_AGREED    2         /* the clock runs from an agreed time from now */
#define TR_DISAGREED     4         /* an agreed clock was told another time */

void tr_init(time_rules_t *t, int64_t floor_ms);

/* `source` says its clock is `wall_ms` at uptime `up_ms` (already
 * corrected by half the round trip). Returns TR_* bits. */
int tr_offer(time_rules_t *t, const char *source, int64_t wall_ms, int64_t up_ms);

/* The clock at uptime `up_ms`: the time set, else the floor. */
int64_t tr_now_ms(const time_rules_t *t, int64_t up_ms);

/* The time to check a certificate's validity against: the clock while it
 * runs from an agreed time, else the floor, with `*floor_only` set. */
int64_t tr_check_ms(const time_rules_t *t, int64_t up_ms, bool *floor_only);

#ifdef __cplusplus
}
#endif
