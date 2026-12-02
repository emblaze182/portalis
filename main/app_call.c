#include <stdatomic.h>
#include <stdio.h>
#include "app_call.h"
#include "app_debug_overlay.h"
#include "app_leds.h"
#include "app_media.h"
#include "app_ui.h"
#include "app_voice.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"

static const char *TAG = "call";

#define CALL_LINE         13
#define RING_AGAIN_US     (10 * 1000000LL)
#define NO_ANSWER_US      (5 * 60 * 1000000LL)
/* While talking, the desk sends `attention` every 14 s; two missing in a
 * row (page dead, desk gone) break the call. This is the doorbell's
 * only watchdog in a call: the media timeout is the desk's. */
#define ATTENTION_US      (14 * 1000000LL)
#define ATTENTION_LOST_US (2 * ATTENTION_US + 3 * 1000000LL)

static call_state_t s_state = CALL_IDLE;
static uint32_t s_call;
static int64_t s_started_us, s_last_ring_us, s_last_chime_us;
static int64_t s_attention_us;   /* talking: last `attention`, or when the talk began */
static bool s_ring_now;          /* send a ring at the next tick */
static bool s_online;
static bool s_callback;          /* the current call was started by a desk */
static atomic_bool s_pressed;

/* Signals for the desk waiting for the next tick (answer, busy). */
#define PENDING_MAX 4
static sig_t s_pending[PENDING_MAX];
static int s_pending_n;

static void queue(sig_kind_t kind, uint32_t call)
{
    if (s_pending_n < PENDING_MAX) {
        s_pending[s_pending_n++] = (sig_t){ .kind = kind, .call = call };
    }
}

static const char *state_text(call_state_t st)
{
    switch (st) {
    case CALL_IDLE: return "idle";
    case CALL_CALLING: return "calling";
    case CALL_RUNG: return "rung (yellow)";
    default: return "talking (green)";
    }
}

static void set_state(call_state_t st, const char *why)
{
    if (st != s_state) {
        ESP_LOGI(TAG, "%s -> %s (%s)", state_text(s_state), state_text(st), why);
    }
    if (st == CALL_TALKING && s_state != CALL_TALKING) {
        app_voice_beep();                              /* the audio opens */
        s_attention_us = esp_timer_get_time();
    }
    s_state = st;
    if (st == CALL_IDLE) {
        debug_overlay_printf(CALL_LINE, "CALL idle%s", s_online ? "" : " | offline");
    } else {
        debug_overlay_printf(CALL_LINE, "CALL %08lx %s%s", (unsigned long)s_call, state_text(st),
                             s_online ? "" : " | offline");
    }
    app_ui_set_call(st, s_online);
    app_leds_set_call(st, s_online);
}

void app_call_init(void)
{
    set_state(CALL_IDLE, "start");
}

void app_call_press(void)
{
    atomic_store(&s_pressed, true);
}

call_state_t app_call_state(void)
{
    return s_state;
}

uint32_t app_call_id(void)
{
    return s_call;
}

/* Returns false if the signal could not be queued now (the outgoing track
 * is still being set up); the caller tries again at the next tick. */
static bool send_sig_for(sig_kind_t kind, uint32_t call, call_send_fn send, void *ctx)
{
    char text[256];
    sig_t s = { .kind = kind, .call = call };
    size_t n = sig_format(&s, text, sizeof(text));
    /* `ring` and `answer` carry what we send and take. */
    if (n && (kind == SIG_RING || kind == SIG_ANSWER) && n + 2 < sizeof(text)) {
        text[n] = ' ';
        size_t m = app_media_desc(text + n + 1, sizeof(text) - n - 1);
        if (m) n += 1 + m;
        else text[n] = '\0';
    }
    if (n && send(text, n, ctx) == 0) {
        ESP_LOGI(TAG, "sent: %s", text);
        return true;
    }
    return false;
}

static bool send_sig(sig_kind_t kind, call_send_fn send, void *ctx)
{
    return send_sig_for(kind, s_call, send, ctx);
}

/* A call broken off while talking (desk gone, or its attention signals
 * stopped). Without a classification by the operator (a topic for later)
 * the visitor's call rings again, so a returning or another desk takes it.
 * A desk's callback simply ends. */
static void broken(int64_t now_us, const char *why)
{
    if (s_callback) {
        set_state(CALL_IDLE, why);
        return;
    }
    s_ring_now = true;
    s_started_us = now_us;                             /* a new 5 minutes to be answered */
    char text[64];
    snprintf(text, sizeof(text), "%s; ringing again", why);
    set_state(CALL_CALLING, text);
}

void app_call_tick(int64_t now_us, bool can_send, call_send_fn send, void *ctx)
{
    if (can_send != s_online) {
        s_online = can_send;
        set_state(s_state, can_send ? "online" : "offline");
    }
    while (s_pending_n && can_send && send_sig_for(s_pending[0].kind, s_pending[0].call, send, ctx)) {
        for (int i = 1; i < s_pending_n; i++) s_pending[i - 1] = s_pending[i];
        s_pending_n--;
    }
    if (!can_send) s_pending_n = 0;                    /* stale once the desk is gone */
    if (atomic_exchange(&s_pressed, false)) {
        if (s_state == CALL_IDLE) {
            s_call = esp_random();
            s_callback = false;
            s_started_us = now_us;
            s_last_chime_us = 0;
            set_state(CALL_CALLING, "bell pressed");
        }
        if (s_state == CALL_CALLING) s_ring_now = true;   /* a press rings again */
    }
    if (s_state == CALL_TALKING && now_us - s_attention_us > ATTENTION_LOST_US) {
        ESP_LOGW(TAG, "no attention signal for %lld s: the call is broken",
                 (long long)((now_us - s_attention_us) / 1000000));
        if (s_callback && can_send) send_sig(SIG_END, send, ctx);
        broken(now_us, "two attention signals missed");
        return;
    }
    if (s_state == CALL_CALLING || s_state == CALL_RUNG) {
        if (now_us - s_started_us > NO_ANSWER_US) {
            if (can_send) send_sig(SIG_END, send, ctx);
            set_state(CALL_IDLE, "no answer");
            return;
        }
    }
    /* Rung too: every desk rings, including one that logs in later, until
     * one answers. */
    if ((s_state == CALL_CALLING || s_state == CALL_RUNG) && can_send &&
        (s_ring_now || now_us - s_last_ring_us >= RING_AGAIN_US)) {
        if (send_sig(SIG_RING, send, ctx)) {
            s_last_ring_us = now_us;
            s_ring_now = false;
            /* The visitor hears each ring, at most every 10 s: not twice
             * when a ring is sent again at once for a desk that joined. */
            if (!s_last_chime_us || now_us - s_last_chime_us >= RING_AGAIN_US - 500000) {
                s_last_chime_us = now_us;
                app_voice_chime();
            }
        } else {
            s_ring_now = true;                         /* again at the next tick */
        }
    }
}

void app_call_on_signal(const sig_t *s, int64_t now_us)
{
    if (s->kind == SIG_CALL) {
        if (s_state == CALL_TALKING && s->call != s_call) {
            ESP_LOGI(TAG, "callback %08lx refused: busy", (unsigned long)s->call);
            queue(SIG_END, s->call);
            return;
        }
        /* Answered at once; it also takes over a waiting ring. Then it is
         * the visitor's call still: if it breaks, the doorbell rings again
         * instead of letting the visitor's ring go. */
        bool visitor = s_state == CALL_CALLING || s_state == CALL_RUNG ||
                       (s_state == CALL_TALKING && !s_callback);
        s_call = s->call;
        s_callback = !visitor;
        set_state(CALL_TALKING, visitor ? "callback took the visitor's ring" : "callback answered");
        queue(SIG_ANSWER, s_call);
        return;
    }
    if (s_state == CALL_IDLE || s->call != s_call) {
        if (s->kind != SIG_ALIVE) {
            ESP_LOGI(TAG, "%s %08lx ignored: not the current call", sig_name(s->kind),
                     (unsigned long)s->call);
        }
        return;
    }
    switch (s->kind) {
    case SIG_RINGING:
        if (s_state == CALL_CALLING) set_state(CALL_RUNG, "a desk confirmed the ring");
        break;
    case SIG_ANSWER:
        set_state(CALL_TALKING, "an operator answered");
        queue(SIG_ANSWER, s_call);                     /* tells the other desks it is taken */
        break;
    case SIG_END:
        set_state(CALL_IDLE, "the operator ended the call");
        break;
    case SIG_ATTENTION:
        if (s_state == CALL_TALKING) {
            s_attention_us = now_us;                   /* keeps the call open */
            app_voice_attention();
        }
        break;
    default:
        break;
    }
    (void)now_us;
}

void app_call_on_desk_joined(void)
{
    if (s_state == CALL_CALLING) s_ring_now = true;
}

void app_call_on_desk_lost(int64_t now_us)
{
    /* Desks hold our incoming track only to confirm a ring or while
     * talking; losing it matters only in a conversation. */
    if (s_state == CALL_TALKING) broken(now_us, "desk lost");
}
