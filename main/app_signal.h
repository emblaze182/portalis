/*
 * The doorbell's signal messages: the one place that knows their wording.
 *
 * Until the daphnis device protocol fixes names and envelope, a signal is
 * one object of plain text, `<word> <call>` or `<word> <number>`:
 *
 *   doorbell -> desk   ring <call>      a visitor rang; repeated until answered
 *                      answer <call>    the doorbell took a callback (at once)
 *                      end <call>       the doorbell ended the call, or is busy
 *                      alive <n>        sent when a desk reaches the doorbell
 *   desk -> doorbell   ringing <call>   the ring reached a desk (yellow symbol)
 *                      answer <call>    an operator answered (green symbol)
 *                      call <call>      an operator calls the doorbell back
 *                      end <call>       the operator ended the call
 *                      get settings, set {...}, restart: settings
 *                      attention <call> every 14 s while talking: the doorbell
 *                                       plays an attention beep; two
 *                                       missing end the call
 *
 * <call> is 8 lower-case hex digits, chosen by whoever starts the call.
 * `ring`, `answer` and `call` may carry a media description after it
 * (app_media.h); sig_parse reads only the first two words.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    SIG_UNKNOWN,
    SIG_RING,
    SIG_RINGING,
    SIG_ANSWER,
    SIG_END,
    SIG_CALL,
    SIG_ATTENTION,
    SIG_ALIVE,           /* keep last: sig_parse reads up to it */
} sig_kind_t;

typedef struct {
    sig_kind_t kind;
    uint32_t call;      /* for ring, ringing, answer, end */
    uint32_t number;    /* for alive */
} sig_t;

/* Writes the text of `s` into `out`; returns its length, 0 if it does not fit. */
size_t sig_format(const sig_t *s, char *out, size_t cap);

/* Reads a signal; kind SIG_UNKNOWN if the text is none of the above. */
sig_t sig_parse(const uint8_t *data, size_t len);

const char *sig_name(sig_kind_t k);
