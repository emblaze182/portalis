/* The rules of time_rules.h. No chip, no flash: checked on the computer. */
#include <string.h>
#include "time_rules.h"

static int64_t abs64(int64_t v) { return v < 0 ? -v : v; }

/* Two times `apart_ms` of uptime apart agree within this. */
static int64_t window(int64_t apart_ms)
{
    return TR_AGREE_MS + abs64(apart_ms) * TR_DRIFT_PPM / 1000000;
}

static void set_clock(time_rules_t *t, int64_t wall_ms, int64_t up_ms)
{
    t->set = true;
    t->offset_ms = wall_ms - up_ms;
    t->set_up_ms = up_ms;
}

static void keep_last(time_rules_t *t, const char *source, int64_t wall_ms, int64_t up_ms)
{
    t->have_last = true;
    strncpy(t->last_source, source ? source : "", sizeof(t->last_source) - 1);
    t->last_source[sizeof(t->last_source) - 1] = 0;
    t->last_wall_ms = wall_ms;
    t->last_up_ms = up_ms;
}

void tr_init(time_rules_t *t, int64_t floor_ms)
{
    memset(t, 0, sizeof(*t));
    t->floor_ms = floor_ms;
}

int tr_offer(time_rules_t *t, const char *source, int64_t wall_ms, int64_t up_ms)
{
    int r = 0;
    bool agrees;
    if (t->agreed) {
        /* the running clock is the second source */
        int64_t own = up_ms + t->offset_ms;
        agrees = abs64(wall_ms - own) <= window(up_ms - t->set_up_ms);
        if (!agrees) r |= TR_DISAGREED;
    } else {
        char name[TR_SOURCE_MAX];
        strncpy(name, source ? source : "", sizeof(name) - 1);
        name[sizeof(name) - 1] = 0;
        int64_t expected = t->last_wall_ms + (up_ms - t->last_up_ms);
        agrees = t->have_last && strcmp(name, t->last_source) != 0 &&
                 abs64(wall_ms - expected) <= window(up_ms - t->last_up_ms);
        if (agrees) r |= TR_NOW_AGREED;
    }
    set_clock(t, wall_ms, up_ms);
    if (agrees) {
        t->agreed = true;
        t->have_last = false;
        if (wall_ms > t->floor_ms) {
            t->floor_ms = wall_ms;
            r |= TR_FLOOR_RAISED;
        }
    } else {
        t->agreed = false;
        keep_last(t, source, wall_ms, up_ms);
    }
    return r;
}

int64_t tr_now_ms(const time_rules_t *t, int64_t up_ms)
{
    return t->set ? up_ms + t->offset_ms : t->floor_ms;
}

int64_t tr_check_ms(const time_rules_t *t, int64_t up_ms, bool *floor_only)
{
    *floor_only = !t->agreed;
    return t->agreed ? up_ms + t->offset_ms : t->floor_ms;
}
