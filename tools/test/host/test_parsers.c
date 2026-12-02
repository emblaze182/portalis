/*
 * Tests on the computer for the two readers of text from the network:
 * the signals (main/app_signal.c) and the media description of a call
 * (main/app_media.c). Built from the firmware's own sources with
 * stand-ins for the hardware and the call; run by ./run.sh with the
 * address and undefined-behaviour sanitizers, so a read or write out of
 * bounds stops the run.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app_call.h"
#include "app_hw.h"
#include "app_media.h"
#include "app_signal.h"

/* --- stand-ins ---------------------------------------------------------- */

static bool hw_display, hw_camera, hw_codec;
static uint32_t call_id;
static call_state_t call_state;

bool app_hw_display(void) { return hw_display; }
bool app_hw_camera(void) { return hw_camera; }
bool app_hw_codec(void) { return hw_codec; }
uint32_t app_call_id(void) { return call_id; }
call_state_t app_call_state(void) { return call_state; }

/* --- checking ----------------------------------------------------------- */

static int failed, checked;

#define CHECK(what) do { \
    checked++; \
    if (!(what)) { failed++; printf("FAILED %s:%d: %s\n", __FILE__, __LINE__, #what); } \
} while (0)

static sig_t parse(const char *text)
{
    return sig_parse((const uint8_t *)text, strlen(text));
}

static void signal_in(const char *text)
{
    app_media_on_signal((const uint8_t *)text, strlen(text));
}

static void hw(bool display, bool camera, bool codec)
{
    hw_display = display;
    hw_camera = camera;
    hw_codec = codec;
}

/* --- signals ------------------------------------------------------------ */

static void test_signals(void)
{
    /* every word, written and read back */
    for (int k = SIG_RING; k <= SIG_ALIVE; k++) {
        sig_t s = { .kind = (sig_kind_t)k, .call = 0x5a3cee21, .number = 17 };
        char text[32];
        size_t n = sig_format(&s, text, sizeof(text));
        CHECK(n > 0 && n == strlen(text));
        sig_t r = sig_parse((const uint8_t *)text, n);
        CHECK(r.kind == s.kind);
        if (k == SIG_ALIVE) CHECK(r.number == 17);
        else CHECK(r.call == 0x5a3cee21);
    }
    char small[8];
    sig_t ring = { .kind = SIG_RING, .call = 1 };
    CHECK(sig_format(&ring, small, sizeof(small)) == 0);       /* does not fit */
    sig_t none = { .kind = SIG_UNKNOWN };
    CHECK(sig_format(&none, small, sizeof(small)) == 0);

    CHECK(parse("ring 5a3cee21").kind == SIG_RING);
    CHECK(parse("ring 5a3cee21").call == 0x5a3cee21);
    CHECK(parse("ringing 00000000").kind == SIG_RINGING);
    CHECK(parse("alive 12").kind == SIG_ALIVE && parse("alive 12").number == 12);

    /* a media description after the call ID: only two words count */
    const char *lng = "ring 5a3cee21 {\"v\":1,\"send\":{\"audio\":\"opus/16000/1\",\"video\":\"avc1.42E01F/1280x960/15/10000\"},"
                      "\"take\":{\"audio\":[\"opus/16000/1\"],\"video\":[\"jpeg/800x480/15\"]}}";
    CHECK(parse(lng).kind == SIG_RING && parse(lng).call == 0x5a3cee21);
    CHECK(parse("answer 5a3cee21 ").kind == SIG_ANSWER);

    /* not signals */
    CHECK(parse("").kind == SIG_UNKNOWN);
    CHECK(parse("ring").kind == SIG_UNKNOWN);
    CHECK(parse("ring ").kind == SIG_UNKNOWN);
    CHECK(parse("ring 5a3cee2").kind == SIG_UNKNOWN);          /* 7 digits */
    CHECK(parse("ring 5a3cee211").kind == SIG_UNKNOWN);        /* 9 digits */
    CHECK(parse("ring 5A3CEE21").kind == SIG_UNKNOWN);         /* upper case */
    CHECK(parse("ring 5a3cee2g").kind == SIG_UNKNOWN);
    CHECK(parse("ring  5a3cee21").kind == SIG_UNKNOWN);        /* two spaces */
    CHECK(parse(" ring 5a3cee21").kind == SIG_UNKNOWN);
    CHECK(parse("Ring 5a3cee21").kind == SIG_UNKNOWN);
    CHECK(parse("rin 5a3cee21").kind == SIG_UNKNOWN);
    CHECK(parse("ring 5a3cee21{\"v\":1}").kind == SIG_UNKNOWN); /* no space before the description */
    CHECK(parse("alive").kind == SIG_UNKNOWN);
    CHECK(parse("alive x").kind == SIG_UNKNOWN);
    CHECK(parse("alive -1").kind == SIG_UNKNOWN);
    CHECK(parse("alive 99999999999").kind == SIG_UNKNOWN);     /* more than 32 bits */
    CHECK(parse("? 5a3cee21").kind == SIG_UNKNOWN);

    /* long text without the spaces where they belong */
    char big[400];
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    CHECK(parse(big).kind == SIG_UNKNOWN);
    memcpy(big, "ring ", 5);
    CHECK(parse(big).kind == SIG_UNKNOWN);                     /* cut inside the second word */

    /* bytes that are not text, and a zero byte inside */
    const uint8_t zero[] = { 'r', 'i', 'n', 'g', ' ', '5', 'a', 0, 'c', 'e', 'e', '2', '1' };
    CHECK(sig_parse(zero, sizeof(zero)).kind == SIG_UNKNOWN);
    CHECK(sig_parse((const uint8_t *)"", 0).kind == SIG_UNKNOWN);
    CHECK(strcmp(sig_name(SIG_RING), "ring") == 0);
    CHECK(strcmp(sig_name((sig_kind_t)99), "?") == 0);
}

/* --- media description -------------------------------------------------- */

#define DESK_FULL  "{\"v\":1,\"send\":{\"audio\":\"opus/48000/1\",\"video\":\"jpeg/480x360/4\"}," \
                   "\"take\":{\"audio\":[\"opus/48000/1\"],\"video\":[\"avc1.42E01F/1920x1080/30\"]}}"
#define DESK_VOICE "{\"v\":1,\"send\":{\"audio\":\"opus/48000/1\"},\"take\":{\"audio\":[\"opus/48000/1\"]}}"

static void test_our_description(void)
{
    char d[256];
    hw(true, true, true);
    CHECK(app_media_desc(d, sizeof(d)) == strlen(d));
    CHECK(strcmp(d, "{\"v\":1,\"send\":{\"audio\":\"opus/16000/1\",\"video\":\"avc1.42E01F/1280x960/15/10000\"},"
                    "\"take\":{\"audio\":[\"opus/16000/1\"],\"video\":[\"jpeg/800x480/15\"]}}") == 0);
    hw(false, false, true);                                    /* speaker and microphone only */
    app_media_desc(d, sizeof(d));
    CHECK(strcmp(d, "{\"v\":1,\"send\":{\"audio\":\"opus/16000/1\"},\"take\":{\"audio\":[\"opus/16000/1\"]}}") == 0);
    hw(false, true, true);                                     /* a camera, no display */
    app_media_desc(d, sizeof(d));
    CHECK(strstr(d, "avc1") && !strstr(d, "jpeg"));
    hw(true, false, true);                                     /* a display, no camera */
    app_media_desc(d, sizeof(d));
    CHECK(!strstr(d, "avc1") && strstr(d, "jpeg"));
    hw(false, false, false);
    app_media_desc(d, sizeof(d));
    CHECK(strcmp(d, "{\"v\":1,\"send\":{},\"take\":{}}") == 0);
    hw(true, true, true);
    char small[40];
    CHECK(app_media_desc(small, sizeof(small)) == 0);          /* does not fit */
}

static void test_desk_description(void)
{
    hw(true, true, true);

    /* a desk that said nothing: video both ways, no promise of voice */
    call_id = 0x11111111;
    signal_in("answer 11111111");
    CHECK(app_media_video_out() && app_media_video_in() && !app_media_voice_in());

    /* the desk page of today */
    call_id = 0x22222222;
    signal_in("answer 22222222 " DESK_FULL);
    CHECK(app_media_video_out() && app_media_video_in() && app_media_voice_in());

    /* a desk with voice only calls back: its `call` comes before the call
     * is ours (the ID is still the last call's), then it is */
    signal_in("call 33333333 " DESK_VOICE);
    call_id = 0x33333333;
    CHECK(!app_media_video_out() && !app_media_video_in() && app_media_voice_in());

    /* its description belongs to its call only */
    call_id = 0x44444444;
    CHECK(app_media_video_out() && app_media_video_in() && !app_media_voice_in());

    /* a description for another call than the current one is not used */
    signal_in("answer 55555555 " DESK_VOICE);
    CHECK(app_media_video_out() && app_media_video_in() && !app_media_voice_in());

    /* while talking, another desk's `call` is refused as busy: the current
     * call keeps what it agreed */
    call_id = 0x33333333;
    signal_in("call 33333333 " DESK_VOICE);
    call_state = CALL_TALKING;
    signal_in("call 99999999 " DESK_FULL);
    CHECK(!app_media_video_out() && !app_media_video_in() && app_media_voice_in());
    signal_in("answer 99999999 " DESK_FULL);
    CHECK(!app_media_video_out() && !app_media_video_in() && app_media_voice_in());
    call_state = CALL_IDLE;

    /* one format as a string where a list is usual */
    call_id = 0x66666666;
    signal_in("answer 66666666 {\"send\":{\"audio\":\"opus/48000/1\",\"video\":\"jpeg/1x1/1\"},\"take\":{\"video\":\"avc1.640028/1x1/1\"}}");
    CHECK(app_media_video_out() && app_media_video_in() && app_media_voice_in());

    /* a desk that takes another video codec only */
    call_id = 0x77777777;
    signal_in("answer 77777777 {\"send\":{},\"take\":{\"video\":[\"vp8/640x480/15\"]}}");
    CHECK(!app_media_video_out() && !app_media_video_in() && !app_media_voice_in());

    /* without the parts, nothing is sent or taken whatever the desk says */
    hw(false, false, true);
    call_id = 0x22222222;
    signal_in("answer 22222222 " DESK_FULL);
    CHECK(!app_media_video_out() && !app_media_video_in() && app_media_voice_in());
    hw(true, true, true);
}

/* What is not a description must change nothing and break nothing. */
static void test_bad_descriptions(void)
{
    hw(true, true, true);
    call_id = 0x22222222;
    signal_in("answer 22222222 " DESK_VOICE);                  /* a known state: voice only */
    static const char *const bad[] = {
        "",
        "answer",
        "answer ",
        "answer 2222222",
        "answer 22222222 {",
        "answer 22222222 {\"send\":",
        "answer 22222222 {\"send\":{\"video\":\"jpeg",
        "answer 22222222 [1,2,3]{",
        "answer 22222222 {]",
        "ring 22222222 " DESK_FULL,                            /* our own word: not from a desk */
        "end 22222222 " DESK_FULL,
        "answer zzzzzzzz " DESK_FULL,                          /* not a call ID */
        "answer 2222222G " DESK_FULL,
        "answer 22222222" DESK_FULL,                           /* no space: not a signal either */
        "call 2222 2222 " DESK_FULL,
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        signal_in(bad[i]);
        checked++;
        if (app_media_video_out() || app_media_video_in() || !app_media_voice_in()) {
            failed++;
            printf("FAILED: \"%s\" changed what the call sends and takes\n", bad[i]);
            signal_in("answer 22222222 " DESK_VOICE);
        }
    }
    /* values of the wrong kind: read as "does not send or take that" */
    signal_in("answer 22222222 {\"send\":5,\"take\":\"x\"}");
    CHECK(!app_media_video_out() && !app_media_video_in() && !app_media_voice_in());
    signal_in("answer 22222222 {\"send\":{\"audio\":7,\"video\":[null,{}]},\"take\":{\"video\":[1,[\"avc1\"]]}}");
    CHECK(!app_media_video_out() && !app_media_video_in() && !app_media_voice_in());
    /* a call ID that is not hex must not become call 0 */
    call_id = 0;
    signal_in("answer zzzzzzzz " DESK_VOICE);
    CHECK(app_media_video_out() && app_media_video_in());
}

/* Random bytes and damaged descriptions: the sanitizers stop the run on any
 * read or write out of bounds. Always the same sequence, so a failure repeats. */
static void test_noise(void)
{
    static const char seed[] = "answer 22222222 " DESK_FULL;
    uint8_t buf[512];
    unsigned x = 12345;
    for (int round = 0; round < 200000; round++) {
        size_t n;
        x = x * 1103515245u + 12345u;
        if (round % 2) {                                       /* a real signal, damaged in a few places */
            n = sizeof(seed) - 1;
            memcpy(buf, seed, n);
            for (int k = 0; k < 1 + (int)(x >> 28); k++) {
                x = x * 1103515245u + 12345u;
                buf[(x >> 8) % n] = (uint8_t)(x >> 20);
            }
            x = x * 1103515245u + 12345u;
            if ((x >> 16) % 4 == 0) n = (x >> 4) % (n + 1);    /* and sometimes cut short */
        } else {                                               /* any bytes */
            n = (x >> 8) % sizeof(buf);
            for (size_t i = 0; i < n; i++) {
                x = x * 1103515245u + 12345u;
                buf[i] = (uint8_t)(x >> 16);
            }
        }
        /* exactly n bytes on the heap, so one byte too far is seen */
        uint8_t *exact = malloc(n ? n : 1);
        memcpy(exact, buf, n);
        (void)sig_parse(exact, n);
        app_media_on_signal(exact, n);
        (void)app_media_video_out();
        free(exact);
    }
    checked++;
}

int main(void)
{
    test_signals();
    test_our_description();
    test_desk_description();
    test_bad_descriptions();
    test_noise();
    printf("%d checks, %d failed\n", checked, failed);
    return failed ? 1 : 0;
}
