#include <stdio.h>
#include <string.h>
#include "app_signal.h"

static const char *const WORDS[] = {
    [SIG_UNKNOWN] = "?",
    [SIG_RING] = "ring",
    [SIG_RINGING] = "ringing",
    [SIG_ANSWER] = "answer",
    [SIG_END] = "end",
    [SIG_CALL] = "call",
    [SIG_ATTENTION] = "attention",
    [SIG_ALIVE] = "alive",
};

const char *sig_name(sig_kind_t k)
{
    return k <= SIG_ALIVE ? WORDS[k] : "?";
}

size_t sig_format(const sig_t *s, char *out, size_t cap)
{
    int n;
    if (s->kind == SIG_ALIVE) {
        n = snprintf(out, cap, "alive %lu", (unsigned long)s->number);
    } else if (s->kind != SIG_UNKNOWN) {
        n = snprintf(out, cap, "%s %08lx", WORDS[s->kind], (unsigned long)s->call);
    } else {
        return 0;
    }
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

static bool parse_number(const char *p, int base, uint32_t *v)
{
    if (!*p) return false;
    uint32_t x = 0;
    for (; *p; p++) {
        int d;
        if (*p >= '0' && *p <= '9') d = *p - '0';
        else if (base == 16 && *p >= 'a' && *p <= 'f') d = *p - 'a' + 10;
        else return false;
        if (x > (UINT32_MAX - (uint32_t)d) / (uint32_t)base) return false;   /* more than 32 bits */
        x = x * base + d;
    }
    *v = x;
    return true;
}

sig_t sig_parse(const uint8_t *data, size_t len)
{
    sig_t s = { .kind = SIG_UNKNOWN };
    char text[48];
    /* Only `<word> <call>` counts; what follows (a media description)
     * is read elsewhere. */
    size_t keep = len < sizeof(text) - 1 ? len : sizeof(text) - 1;
    memcpy(text, data, keep);
    text[keep] = '\0';
    char *arg = strchr(text, ' ');
    if (!arg) return s;
    *arg++ = '\0';
    char *rest = strchr(arg, ' ');
    if (rest) *rest = '\0';
    else if (keep < len) return s;                     /* cut inside the second word */
    for (int k = SIG_RING; k <= SIG_ALIVE; k++) {
        if (strcmp(text, WORDS[k]) != 0) continue;
        bool ok = k == SIG_ALIVE ? parse_number(arg, 10, &s.number)
                                 : strlen(arg) == 8 && parse_number(arg, 16, &s.call);
        if (ok) s.kind = (sig_kind_t)k;
        break;
    }
    return s;
}
