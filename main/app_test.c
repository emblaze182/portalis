#include "app_test.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app_keepalive.h"
#include "app_leds.h"
#include "app_moqt.h"
#include "app_settings.h"
#include "app_status.h"
#include "app_ui.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "net_time.h"

static const char *TAG = "test";

#define FIRST_US        (60 * 1000000LL)        /* after the first registration */
#define RESEND_US       (5 * 1000000LL)         /* `test` again until answered */
#define ANSWER_US       (20 * 1000000LL)        /* no answer: failed */
#define TALK_US         (10 * 1000000LL)        /* audio both ways */
#define RESULT_US       (10 * 1000000LL)        /* no result after the report: failed */
#define CANCELLED_US    (5 * 60 * 1000000LL)    /* again after a ring or call */
#define RETRY_STEP_US   (5 * 60 * 1000000LL)    /* 5, 10, 15 min after a failure */
#define FAILING_AFTER   3                       /* failures in a row */
#define FAILING_RETRY_US (15 * 60 * 1000000LL)  /* while failing */
#define HOUR_US         (3600 * 1000000LL)

typedef enum { T_IDLE, T_CALLING, T_TALKING, T_WAITING } tstate_t;

static atomic_bool s_requested;
static tstate_t s_state = T_IDLE;
static uint32_t s_call;
static int64_t s_since_us, s_sent_us;
static int64_t s_next_us;               /* 0: not scheduled yet (before the first registration) */
static int64_t s_last_ok_us;            /* monotonic end of the last passed test, 0 = none */
static int s_interval_h;
static int s_fails;
static bool s_want_now;

/* written here, read by app_test_status from any task */
static volatile bool s_failing, s_done, s_last_ok;
static int64_t s_last_at_ms;
static volatile float s_last_quality;
static char s_last_why[64];

/* What app_test_status reads from other tasks, copied under a lock at the
 * end of each tick: 64-bit values are not read in one piece. */
static portMUX_TYPE s_snap_lock = portMUX_INITIALIZER_UNLOCKED;
static struct { bool running, want_now; int64_t next_us, last_at_ms; } s_snap;

static void snapshot(void)
{
    portENTER_CRITICAL(&s_snap_lock);
    s_snap.running = s_state != T_IDLE;
    s_snap.want_now = s_want_now;
    s_snap.next_us = s_next_us;
    s_snap.last_at_ms = s_last_at_ms;
    portEXIT_CRITICAL(&s_snap_lock);
}

/* audio heard during the test */
static uint32_t s_rx;
static uint64_t s_gmin, s_gmax;
static int64_t s_transit;
static double s_jitter;                 /* RFC 3550, in 1/48000 s */

void app_test_request(void)
{
    atomic_store(&s_requested, true);
}

bool app_test_audio_on(void)
{
    return s_state == T_TALKING || s_state == T_WAITING;
}

void app_test_audio(uint64_t group, uint64_t ts48, bool has_ts, int64_t now_us)
{
    if (!app_test_audio_on()) return;
    if (!s_rx || group < s_gmin) s_gmin = group;
    if (!s_rx || group > s_gmax) s_gmax = group;
    s_rx++;
    if (has_ts) {
        int64_t arrival = now_us * 48 / 1000;
        int64_t transit = arrival - (int64_t)ts48;
        if (s_rx > 1) {
            int64_t d = llabs(transit - s_transit);
            s_jitter += ((double)d - s_jitter) / 16.0;
        }
        s_transit = transit;
    }
}

static int64_t interval_us(void)
{
    return (int64_t)s_interval_h * HOUR_US;
}

static void set_failing(bool on, const char *why)
{
    if (on == s_failing) return;
    s_failing = on;
    app_ui_set_test_failed(on);
    app_leds_set_test_failed(on);
    char note[96];
    if (on) snprintf(note, sizeof(note), "test failed %s", why);
    else snprintf(note, sizeof(note), "test ok");
    ESP_LOGW(TAG, "%s", note);
    app_moqt_notify(note);
}

/* The test is over: passed or failed (not cancelled). */
static void finish(bool ok, float quality, const char *why, int64_t now_us)
{
    s_state = T_IDLE;
    s_done = true;
    s_last_ok = ok;
    s_last_quality = quality;
    s_last_at_ms = net_time_now_ms();
    snprintf(s_last_why, sizeof(s_last_why), "%s", ok ? "" : why);
    s_want_now = false;
    if (ok) {
        ESP_LOGI(TAG, "test call %08lx passed, quality %.2f", (unsigned long)s_call, quality);
        s_fails = 0;
        s_last_ok_us = now_us;
        s_next_us = now_us + interval_us();
        set_failing(false, NULL);
        app_ka_check_after_test();                 /* the learned keep-alive, once */
        return;
    }
    s_fails++;
    ESP_LOGW(TAG, "test call %08lx failed (%d in a row): %s", (unsigned long)s_call, s_fails, why);
    if (s_fails >= FAILING_AFTER) set_failing(true, why);
    s_next_us = now_us + (s_fails < FAILING_AFTER ? RETRY_STEP_US * s_fails : FAILING_RETRY_US);
}

static bool send_text(const char *text, call_send_fn send, void *ctx)
{
    if (send(text, strlen(text), ctx) != 0) return false;
    ESP_LOGI(TAG, "sent: %s", text);
    return true;
}

static void start(int64_t now_us)
{
    s_call = esp_random();
    s_state = T_CALLING;
    s_since_us = now_us;
    s_sent_us = 0;
    s_rx = 0;
    s_jitter = 0;
    ESP_LOGI(TAG, "test call %08lx: calling the test service", (unsigned long)s_call);
}

bool app_test_tick(int64_t now_us, bool registered, uint32_t rtt_ms, call_send_fn send, void *ctx)
{
    tstate_t was = s_state;
    bool was_done = s_done;
    settings_t set;
    app_settings_get(&set);
    if (set.test_interval_h != s_interval_h) {
        s_interval_h = set.test_interval_h;
        /* counted from the last passed test; a failing doorbell keeps its retries */
        if (s_last_ok_us && !s_fails) s_next_us = s_last_ok_us + interval_us();
    }
    if (registered && !s_next_us) s_next_us = now_us + FIRST_US;
    if (atomic_exchange(&s_requested, false)) s_want_now = true;
    bool busy = app_call_state() != CALL_IDLE;
    char text[160];

    switch (s_state) {
    case T_IDLE:
        if (registered && !busy && (s_want_now || (s_next_us && now_us >= s_next_us))) start(now_us);
        break;
    case T_CALLING:
    case T_TALKING:
    case T_WAITING:
        if (busy) {
            /* A ring or a call: the test gives way at once. */
            snprintf(text, sizeof(text), "end %08lx", (unsigned long)s_call);
            if (registered) send_text(text, send, ctx);
            ESP_LOGI(TAG, "test call %08lx cancelled: a call", (unsigned long)s_call);
            s_state = T_IDLE;
            s_next_us = now_us + CANCELLED_US;
            s_want_now = false;                        /* a request waits as well */
            break;
        }
        if (!registered) {
            finish(false, 0, "connection lost", now_us);
            break;
        }
        if (s_state == T_CALLING) {
            if (now_us - s_since_us > ANSWER_US) {
                /* tell the service, should it answer late: it lets go of our line */
                snprintf(text, sizeof(text), "end %08lx", (unsigned long)s_call);
                send_text(text, send, ctx);
                finish(false, 0, "the test service did not answer", now_us);
            } else if (!s_sent_us || now_us - s_sent_us >= RESEND_US) {
                /* with the up time and why it started: the service sees a boot loop */
                snprintf(text, sizeof(text), "test %08lx %d %lld %s", (unsigned long)s_call, s_interval_h,
                         (long long)(now_us / 1000000), app_status_reset_reason());
                if (send_text(text, send, ctx)) s_sent_us = now_us;
            }
        } else if (s_state == T_TALKING && now_us - s_since_us >= TALK_US) {
            uint64_t expected = s_rx ? s_gmax - s_gmin + 1 : 0;
            snprintf(text, sizeof(text),
                     "test report %08lx {\"rx\":%lu,\"lost\":%llu,\"jitter_ms\":%.1f,\"rtt_ms\":%lu}",
                     (unsigned long)s_call, (unsigned long)s_rx,
                     (unsigned long long)(expected > s_rx ? expected - s_rx : 0), s_jitter / 48.0,
                     (unsigned long)rtt_ms);
            if (send_text(text, send, ctx)) {
                s_state = T_WAITING;
                s_since_us = now_us;
            }
        } else if (s_state == T_WAITING && now_us - s_since_us > RESULT_US) {
            snprintf(text, sizeof(text), "end %08lx", (unsigned long)s_call);
            send_text(text, send, ctx);
            finish(false, 0, "no result from the test service", now_us);
        }
        break;
    }
    snapshot();
    return s_state != was || s_done != was_done;
}

/* `<word> <call>`: the call id, or 0 if the text is not for us. */
static uint32_t call_of(const char *t, size_t n, const char *word)
{
    size_t w = strlen(word);
    if (n < w + 9 || memcmp(t, word, w) != 0 || t[w] != ' ') return 0;
    char id[9];
    memcpy(id, t + w + 1, 8);
    id[8] = '\0';
    return (uint32_t)strtoul(id, NULL, 16);
}

bool app_test_on_signal(const uint8_t *data, size_t len, int64_t now_us)
{
    const char *t = (const char *)data;
    if (s_state == T_IDLE) {
        /* late words of a finished test */
        return len > 12 && memcmp(t, "test result ", 12) == 0;
    }
    if (call_of(t, len, "answer") == s_call) {
        if (s_state == T_CALLING) {
            ESP_LOGI(TAG, "test call %08lx answered: audio both ways", (unsigned long)s_call);
            s_state = T_TALKING;
            s_since_us = now_us;
        }
        return true;
    }
    if (call_of(t, len, "end") == s_call) {
        finish(false, 0, s_state == T_CALLING ? "refused by the test service" : "ended by the test service", now_us);
        return true;
    }
    if (call_of(t, len, "test result") == s_call) {
        /* test result <call> ok <q> | failed <q or -> <why> */
        char buf[160];
        size_t n = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
        memcpy(buf, t, n);
        buf[n] = '\0';
        char *p = buf + (n < 20 ? n : 20);             /* after "test result xxxxxxxx" */
        while (*p == ' ') p++;
        bool ok = strncmp(p, "ok", 2) == 0;
        p += ok ? 2 : strncmp(p, "failed", 6) == 0 ? 6 : 0;
        while (*p == ' ') p++;
        float q = strtof(p, NULL);
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;
        finish(ok, q, *p ? p : "failed", now_us);
        return true;
    }
    return false;
}

void app_test_on_lost(void)
{
    if (s_state == T_TALKING || s_state == T_WAITING) {
        finish(false, 0, "the test service went away", esp_timer_get_time());
    }
}

bool app_test_running(void)
{
    portENTER_CRITICAL(&s_snap_lock);
    bool r = s_snap.running;
    portEXIT_CRITICAL(&s_snap_lock);
    return r;
}

void app_test_status(app_test_status_t *out)
{
    portENTER_CRITICAL(&s_snap_lock);
    __typeof__(s_snap) snap = s_snap;
    portEXIT_CRITICAL(&s_snap_lock);
    *out = (app_test_status_t){
        .running = snap.running,
        .failing = s_failing,
        .done = s_done,
        .last_at_ms = snap.last_at_ms,
        .last_ok = s_last_ok,
        .last_quality = s_last_quality,
    };
    int64_t now = esp_timer_get_time();
    if (!snap.running && snap.next_us && !snap.want_now) out->next_in_s = snap.next_us > now ? (snap.next_us - now) / 1000000 : 0;
    snprintf(out->last_why, sizeof(out->last_why), "%s", s_last_why);
}
