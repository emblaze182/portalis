/*
 * The doorbell's standing MoQT session with the daphnis relay (Stage 4), and
 * the signals of its calls (Stage 6, app_call.c).
 *
 * Connects, sends SETUP with the connect count, holds the
 * waiting SUBSCRIBE for its incoming signal track. Signals from a desk go to
 * the call; the call's signals go out on the outgoing track, which is
 * published only when there is something to send. When a desk reaches the
 * doorbell it gets `alive` at once (no periodic `alive`: with many
 * doorbells that would be steady traffic for nothing). After a lost session it reconnects after a
 * random time spread evenly over a window that starts at 5 s and doubles to
 * CONFIG_APP_RECONNECT_MAX_MS (the relays use 10 minutes; 60 s here); a session that lasted a minute resets the window.
 *
 * Moves make before break: on a GOAWAY, to IPv6, or to a
 * local relay, a second session opens while the first runs; once it is
 * registered it takes over (the call, signals, voice, video), the old one
 * keeps carrying what has not moved yet, and closes once the new one
 * publishes all of it (1 s at least, 5 s at most). At the same relay (a
 * GOAWAY, IPv4 to IPv6) the new SETUP says MOVE_OPTION and its tracks keep
 * the old session's names, so the relay moves them over; a call goes on.
 * What arrives on both sessions meanwhile is taken once (by group).
 * Never MOVE_OPTION after a restart: a dead session goes at once.
 */
#include <string.h>
#include "app_call.h"
#include "app_debug_overlay.h"
#include "app_signal.h"
#include "app_desk_video.h"
#include "app_voice.h"
#include "app_camera.h"
#include "app_moqt.h"
#include "app_identity.h"
#include "app_update.h"
#include "app_media.h"
#include "app_hw.h"
#include "app_settings.h"
#include "app_status.h"
#include "app_test.h"
#include "app_director.h"
#include "app_discovery.h"
#include "app_ui.h"
#include "app_leds.h"
#include "app_keepalive.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "moq.h"
#include "net_if.h"
#include "net_time.h"
#include "nvs.h"
#include "qc_driver.h"
#include "sdkconfig.h"

static const char *TAG = "moqt_app";

#define STATUS_LINE      12
#define WINDOW_START_MS  5000
#define WINDOW_MAX_MS    CONFIG_APP_RECONNECT_MAX_MS   /* the relays: 10 min */
#define HANDSHAKE_LIMIT_US (10 * 1000000LL)
/* IPv6 first: a shorter handshake limit, so a broken IPv6 path costs
 * little before IPv4 takes over; then IPv6 rests, 10 min doubling to 6 h. */
#define V6_HANDSHAKE_US  (4 * 1000000LL)
#define V6_REST_START_US (10 * 60 * 1000000LL)
#define V6_REST_MAX_US   (6 * 3600 * 1000000LL)
#define V6_CHECK_US      (5 * 1000000LL)       /* on IPv4: look for IPv6 this often */

typedef enum { ROLE_MAIN, ROLE_NEXT, ROLE_LEAVING } role_t;

typedef struct {
    const app_moqt_identity_t *id;
    moq_client_t *moq;
    uint64_t count;
    uint64_t tag;                /* names its tracks: its count, or the older session's on a move */
    bool move;                   /* opened as a move at the same relay: SETUP with MOVE_OPTION */
    role_t role;
    int64_t role_since_us;
    int64_t move_retry_us;       /* no new move before this */
    bool out_ok;                 /* its outgoing signal track was accepted */
    qc_drv_t *drv;
    qc_driver_config_t cfgs;     /* its driver configuration (cfg points here) */
    uint8_t key[32], cert[1024]; /* its credentials, for the handshake */
    char addr[48], host[96];
    uint16_t port;
    char addr6[48];              /* the relay's IPv6 address, for a move once usable; "" = none */
    uint16_t port6;
    int core;                    /* the core it was asked to start on, -1 = any */
    int64_t start_us, connected_us, last_signal_us;
    uint32_t signals_in, signals_out, out_refused, alive;
    bool goaway;
    bool goaway_other;           /* its GOAWAY names another relay server: goaway_to */
    dir_place_t goaway_to;
    bool has_relay_time;         /* the relay's SETUP said its time */
    uint64_t relay_time_ms;      /* its time then, Unix ms */
    bool v6;                     /* this session runs over IPv6 */
    bool local;                  /* at a local relay found on the network */
    bool fixed;                  /* at the configured core relay (no local relay, no director) */
    int dir_sub;                 /* `.relay/directors` there, -1 when none */
    bool dir_asked;
    bool cut_off;                /* REACH: the relay does not reach the core */
    int64_t cut_off_at_us;       /* when the relay was cut off */
    bool link_lost;              /* ended because the network link went down */
    char why[72];                /* how it ended, for the desk */
    int64_t handshake_limit_us, v6_check_us;
    bool desk_here;              /* a publisher holds our incoming track */
    bool alive_due;              /* send `alive`: a desk just reached us */
    bool settings_due;           /* send `settings {...}` */
    bool status_due;             /* send `status {...}` */
    bool media_due;              /* send `media {...}` */
    qc_driver_config_t *cfg;     /* to tick faster during a call */
    int voice_sub, voice_pub;    /* media slots, -1 when none */
    int desk_video_sub;          /* pictures from the desk, -1 when none */
    int64_t voice_pub_try_us;
    uint32_t voice_unsent;       /* packets of this call with no live publish */
    int64_t call_over_us;        /* when the last call ended, 0 when reported */
    int video_pub;
    int64_t video_pub_try_us;
    int64_t video_stream;        /* the current group's subgroup stream, -1 when none */
    int64_t video_old[4];        /* earlier groups' streams, closed, maybe not all sent */
    int video_old_n;
    uint64_t video_group;
    bool video_wait_key;
    /* bit rate adaptation */
    uint32_t video_rate, video_drops, rate_last_drops;
    uint64_t rate_last_sent, rate_last_lost;
    int64_t rate_check_us;
    int rate_clean_s;
    /* certificate renewal over the relay */
    int cert_sub, cert_pub;      /* slots, -1 when none */
    int64_t renew_start_us;      /* 0 when no renewal runs */
    bool cert_sent;
    uint32_t keep_ms;            /* its keep-alive in force, once connected */
    char state[48];
} sess_t;

/* At most two sessions at once: the main one, and the next during a move
 * (before it takes over) or the leaving one (after). */
static sess_t s_pool[2];
static sess_t *s_main, *s_next, *s_leaving;
static uint32_t s_sessions;

/* What arrives on both sessions during a move is taken once: the last
 * groups seen per track, while a move runs and 2 s after. */
#define SEEN_N 64
typedef struct { uint64_t g[SEEN_N]; int n, at; } seen_t;
static seen_t s_seen_signal, s_seen_audio;
static int64_t s_dedup_until_us;

static bool repeat(seen_t *r, uint64_t group)
{
    if (esp_timer_get_time() >= s_dedup_until_us) {
        r->n = r->at = 0;
        return false;
    }
    for (int i = 0; i < r->n; i++) {
        if (r->g[i] == group) return true;
    }
    r->g[r->at] = group;
    r->at = (r->at + 1) % SEEN_N;
    if (r->n < SEEN_N) r->n++;
    return false;
}

static const char *state_name(moq_state_t s)
{
    switch (s) {
    case MOQ_STATE_SETUP_SENT: return "SETUP sent";
    case MOQ_STATE_READY: return "ready";
    case MOQ_STATE_WAITING: return "registered, waiting";
    case MOQ_STATE_PUBLISHER: return "registered, publisher joined";
    default: return "failed";
    }
}

static void show(const sess_t *s)
{
    char cut[40] = "";
    if (s->cut_off) snprintf(cut, sizeof(cut), " CUT OFF %llds",
                             (long long)((esp_timer_get_time() - s->cut_off_at_us) / 1000000));
    if (s != s_main) return;
    debug_overlay_printf(STATUS_LINE, "MOQT #%lu %s %s %s%s | in %lu out %lu",
                         (unsigned long)s_sessions, s->local ? "local" : "core", s->v6 ? "v6" : "v4", s->state, cut,
                         (unsigned long)s->signals_in, (unsigned long)s->signals_out);
}

/* Where the doorbell hangs, for the settings JSON: "core", "local" or "". */
static volatile const char *s_relay_kind = "";
static volatile bool s_relay_cut_off;

const char *app_moqt_relay(void)
{
    return s_relay_cut_off ? "local, cut off" : (const char *)s_relay_kind;
}

/* --- MoQT callbacks ---------------------------------------------------- */

/* REACH from the relay: sent by a local relay when it has no
 * path to the core and finds none in time, and again once it has one. The
 * session stays: desks at the same local relay still reach the doorbell. */
static void on_reach(void *ctx, bool core, uint64_t cut_off_ms)
{
    sess_t *s = ctx;
    s->cut_off = !core;
    s->cut_off_at_us = esp_timer_get_time() - (int64_t)cut_off_ms * 1000;
    if (s != s_main) return;
    s->status_due = true;
    s_relay_cut_off = s->cut_off;
    app_ui_set_cut_off(s->cut_off);
    app_leds_set_cut_off(s->cut_off);
    if (s->cut_off) ESP_LOGW(TAG, "REACH: the relay is cut off from the core since %llu ms", (unsigned long long)cut_off_ms);
    else ESP_LOGI(TAG, "REACH: the relay reaches the core again");
    show(s);
}

/* The relay's SETUP: its time sets the clock (net_time.h), for every
 * session, a move's too. */
static void take_relay_time(sess_t *s)
{
    uint64_t t;
    if (!s->moq || !moq_relay_time(s->moq, &t)) return;
    qc_stats_t st = { 0 };
    if (s->drv) qc_get_stats(qc_drv_conn(s->drv), &st);
    s->has_relay_time = true;
    s->relay_time_ms = t;
    net_time_offer(s->host, (int64_t)t, st.srtt_us);
}

static void on_state(void *ctx, moq_state_t st, const char *detail)
{
    sess_t *s = ctx;
    bool here = st == MOQ_STATE_PUBLISHER;
    if (st == MOQ_STATE_READY) take_relay_time(s);
    if (s != s_main) {                                 /* a session that comes or goes in a move */
        s->desk_here = here;
        snprintf(s->state, sizeof(s->state), "%s", state_name(st));
        ESP_LOGI(TAG, "%s session: %s (%s)", s->role == ROLE_NEXT ? "next" : "leaving", state_name(st), detail);
        return;
    }
    if (s->desk_here && !here) {
        app_call_on_desk_lost(esp_timer_get_time());
        app_test_on_lost();                            /* the test service let go */
    }
    if (!s->desk_here && here) {
        /* A desk joined: it subscribed to our outgoing track before it
         * published, so `alive` now opens that track for it at once
         * instead of at the next 10 s tick. */
        s->alive_due = true;
        s->settings_due = true;                    /* the desk learns the alias */
        s->status_due = true;                      /* and how the doorbell is */
        app_call_on_desk_joined();
    }
    s->desk_here = here;
    snprintf(s->state, sizeof(s->state), "%s", state_name(st));
    ESP_LOGI(TAG, "%s (%s)", state_name(st), detail);
    show(s);
}

static void on_signal(void *ctx, uint64_t group, const uint8_t *d, size_t n)
{
    if (repeat(&s_seen_signal, group)) return;         /* already taken on the other session */
    sess_t *s = s_main ? s_main : ctx;
    s->signals_in++;
    bool secret = false;                               /* Never log a password */
    for (size_t i = 0; i + 16 <= n && !secret; i++) secret = memcmp(d + i, "console_password", 16) == 0;
    if (secret) {
        ESP_LOGI(TAG, "signal in, group %llu: settings with the console password (not shown)", (unsigned long long)group);
    } else {
        ESP_LOGI(TAG, "signal in, group %llu: \"%.*s\"", (unsigned long long)group, (int)n, d);
    }
    /* Settings from the desk: `get settings`, `set {...}`; the
     * answer is always all settings, as they are now. */
    if (n == 12 && memcmp(d, "get settings", 12) == 0) {
        s->settings_due = true;
    } else if (n == 10 && memcmp(d, "get status", 10) == 0) {
        s->status_due = true;
    } else if (n == 9 && memcmp(d, "get media", 9) == 0) {
        s->media_due = true;
    } else if (n == 7 && memcmp(d, "restart", 7) == 0) {
        /* For settings that apply at start (agc_gain_db). Never in a call. */
        if (app_call_state() == CALL_IDLE) {
            ESP_LOGW(TAG, "restart asked by the desk");
            vTaskDelay(pdMS_TO_TICKS(300));
            app_ui_before_restart();
            esp_restart();
        }
        ESP_LOGW(TAG, "restart asked by the desk: not during a call");
    } else if (n > 4 && memcmp(d, "set ", 4) == 0) {
        char err[48];
        if (!app_settings_set_json((const char *)d + 4, n - 4, err, sizeof(err))) {
            ESP_LOGW(TAG, "settings from the desk refused: %s", err);
        }
        s->settings_due = true;
    } else if (n == 4 && memcmp(d, "test", 4) == 0) {
        app_test_request();                            /* a test call now */
    } else if (n == 10 && memcmp(d, "nat forget", 10) == 0) {
        app_ka_forget();                               /* learn the keep-alive again, now */
        s->status_due = true;
    } else if (app_test_on_signal(d, n, esp_timer_get_time())) {
        s->status_due = true;
    } else {
        app_media_on_signal(d, n);                     /* the desk's description */
        sig_t sig = sig_parse(d, n);
        if (sig.kind != SIG_UNKNOWN) app_call_on_signal(&sig, esp_timer_get_time());
    }
    show(s);
}

static void on_publish_result(void *ctx, bool accepted, uint64_t code, const char *reason)
{
    sess_t *s = ctx;
    s->out_ok = accepted;
    if (accepted) {
        ESP_LOGI(TAG, "outgoing track accepted");
    } else {
        s->out_refused++;
        ESP_LOGW(TAG, "outgoing track refused: 0x%llx %s", (unsigned long long)code, reason);
    }
}

/* GOAWAY: an empty URI (or one that does not read) moves to the same
 * relay with MOVE_OPTION; one naming another relay server moves there,
 * make before break, and the doorbell closes the old session itself once
 * the new one is registered (the relay network's form, dir_answer.h). */
static void on_goaway(void *ctx, const char *uri, uint64_t timeout)
{
    sess_t *s = ctx;
    s->goaway = true;
    s->goaway_other = false;
    dir_place_t p;
    dir_goaway_t k = dir_parse_goaway(uri, CONFIG_APP_NETWORK, &p);
    if (k == DIR_GOAWAY_RELAY && strcmp(p.name, s->host) != 0) {
        s->goaway_to = p;
        s->goaway_other = true;
    }
    ESP_LOGI(TAG, "GOAWAY%s%s, %llu ms: %s", uri && uri[0] ? " to " : "", uri ? uri : "", (unsigned long long)timeout,
             s->goaway_other ? "another relay" : k == DIR_GOAWAY_UNREAD ? "not readable, the same relay" : "the same relay");
}

static volatile bool s_test_move;

/* --- the connection record for the desk ----------------------------
 * RAM only, from the start: when the doorbell came online (its main session
 * registered; a move keeps it online), how often it dropped, and the last
 * drop's time, reason and time offline. Written and read by this task. */
static bool s_online;
static int64_t s_online_at_ms;
static uint32_t s_drops;
static int64_t s_drop_at_ms, s_drop_off_ms;
static int64_t s_off_since_us;         /* offline since (monotonic); 0 at the start = since boot */
static int64_t s_off_total_us;         /* offline time since the start, outages that ended */
static char s_drop_why[72];
static volatile uint32_t s_keep_ms, s_nat_ms;    /* for the status: the main session's */
static volatile bool s_nat_probe;

static void went_online(void)
{
    s_online = true;
    s_online_at_ms = net_time_now_ms();
    int64_t off = esp_timer_get_time() - s_off_since_us;
    s_off_total_us += off;
    if (s_drop_at_ms) s_drop_off_ms = off / 1000;
}

static void went_offline(const char *why)
{
    s_online = false;
    s_drops++;
    s_drop_at_ms = net_time_now_ms();
    s_drop_off_ms = 0;
    s_off_since_us = esp_timer_get_time();
    snprintf(s_drop_why, sizeof(s_drop_why), "%s", why);
}

void app_moqt_status(app_moqt_status_t *out)
{
    *out = (app_moqt_status_t){
        .online = s_online, .online_at_ms = s_online ? s_online_at_ms : 0,
        .drops = s_drops, .drop_at_ms = s_drop_at_ms, .drop_off_ms = s_drop_off_ms,
        .off_total_ms = (s_off_total_us + (s_online ? 0 : esp_timer_get_time() - s_off_since_us)) / 1000,
        .keep_alive_ms = s_online ? s_keep_ms : 0, .nat_ms = s_nat_ms, .nat_probe = s_nat_probe,
    };
    snprintf(out->drop_why, sizeof(out->drop_why), "%s", s_drop_why);
}

void app_moqt_test_move(void)
{
    s_test_move = true;
}

/* --- voice ------------------------------------------------------------- */

#define VOICE_ALIAS     2
#define TICK_IDLE_MS    50
#define TICK_VOICE_MS   5
#define PUB_RETRY_US    (1000 * 1000LL)

static void on_audio(void *ctx, uint64_t group, uint64_t ts48, bool has_ts, const uint8_t *d, size_t n)
{
    if (repeat(&s_seen_audio, group)) return;          /* already taken on the other session */
    if (app_test_audio_on()) {                         /* a test call: counted, not played */
        app_test_audio(group, ts48, has_ts, esp_timer_get_time());
        return;
    }
    app_voice_play(group, ts48, has_ts, d, n);
}

/* During a call: subscribe to the desk's voice (`audio-in`), publish ours
 * (`audio-out`, retried while nobody listens yet) and send its packets as
 * datagrams. Otherwise all of it is closed. */
static void on_desk_video(void *ctx, uint64_t group, size_t total, size_t offset, const uint8_t *d, size_t n)
{
    if (ctx != s_main) return;                         /* pictures from the main session only */
    app_desk_video_part(group, total, offset, d, n);
}

#define DESK_PICTURE_STREAMS 4   /* 4 pictures a second */

static void desk_video_end(sess_t *s)
{
    uint32_t stopped = moq_media_stopped(s->moq, s->desk_video_sub);
    if (stopped) ESP_LOGI(TAG, "desk pictures: %lu stopped for a newer one", (unsigned long)stopped);
    moq_media_unsubscribe(s->moq, s->desk_video_sub);
    app_desk_video_stop();
}

static void voice_tick(sess_t *s, bool registered, int64_t now)
{
    bool call = app_call_state() == CALL_TALKING;
    bool talking = registered && (call || app_test_audio_on());    /* a test call: audio only */
    app_voice_set_warm(app_call_state() != CALL_IDLE || app_test_running());
    app_voice_set_active(talking);
    s->cfg->tick_ms = registered && (app_call_state() != CALL_IDLE || app_test_audio_on()) ? TICK_VOICE_MS : TICK_IDLE_MS;
    if (!talking) {
        if (s->voice_unsent >= 100) {                  /* a few before the publish is live are usual */
            ESP_LOGW(TAG, "voice: %lu packets of the call not sent, no live publish", (unsigned long)s->voice_unsent);
        }
        s->voice_unsent = 0;
        if (s->voice_sub >= 0) moq_media_unsubscribe(s->moq, s->voice_sub);
        if (s->voice_pub >= 0) moq_media_done(s->moq, s->voice_pub);
        if (s->desk_video_sub >= 0) {
            desk_video_end(s);
        }
        s->voice_sub = s->voice_pub = s->desk_video_sub = -1;
        return;
    }
    if (s->voice_sub < 0) s->voice_sub = moq_media_subscribe(s->moq, "audio-in", on_audio, s);
    /* The desk's pictures only with a display, and if the desk sends them. */
    if (call && app_media_video_in() && s->desk_video_sub < 0) {
        s->desk_video_sub = moq_media_subscribe_parts(s->moq, "video-in", on_desk_video, s);
        /* A newer picture makes the older worthless: at most a second's worth
         * open, so they never fill the relay's places at us and a signal is
         * never dropped for want of one. */
        moq_media_keep_newest(s->moq, s->desk_video_sub, DESK_PICTURE_STREAMS);
    } else if ((!call || !app_media_video_in()) && s->desk_video_sub >= 0) {
        desk_video_end(s);
        s->desk_video_sub = -1;
    }
    moq_pub_state_t ps = s->voice_pub >= 0 ? moq_media_state(s->moq, s->voice_pub) : MOQ_PUB_NONE;
    if (ps != MOQ_PUB_LIVE && ps != MOQ_PUB_WAITING && now - s->voice_pub_try_us >= PUB_RETRY_US) {
        char track[32];
        snprintf(track, sizeof(track), "audio-out.%llx", (unsigned long long)s->tag);
        s->voice_pub = moq_media_publish(s->moq, track, VOICE_ALIAS);
        s->voice_pub_try_us = now;
    }
    /* During a move, the leaving session carries our voice until ours is live. */
    sess_t *via = ps == MOQ_PUB_LIVE ? s : NULL;
    if (!via && s_leaving && s_leaving->voice_pub >= 0 &&
        moq_media_state(s_leaving->moq, s_leaving->voice_pub) == MOQ_PUB_LIVE) via = s_leaving;
    voice_packet_t p;
    while (app_voice_take(&p)) {
        if (via) {
            moq_media_send(via->moq, via->voice_pub, p.seq, p.ts48, p.data, p.len);
        } else if (++s->voice_unsent == 100) {          /* 2 s: say it while the call runs */
            static const char *const names[] = { "none", "waiting", "live", "refused", "ended" };
            ESP_LOGW(TAG, "voice: not sent for 2 s, the publish is %s", names[ps]);
        }
    }
}

/* --- video ------------------------------------------------------------- */

#define VIDEO_ALIAS      3
#define VIDEO_STREAM_CAP (1024 * 1024) /* a keyframe and the frames after it */
#define RATE_MIN         2500000
#define RATE_MAX         10000000
#define RATE_START       4000000
#define RATE_CLEAN_S     5             /* clean seconds before going up */
#define IDLE_LOW_PCT     15            /* audio first: video gives way below this */
#define IDLE_OK_PCT      25            /* and may grow only above this */

/* The lower idle share of the two cores over the last call, in percent;
 * -1 the first time. From the idle tasks' run-time counters (microseconds). */
static int min_idle_pct(void)
{
    static uint32_t last_idle[2];
    static int64_t last_us;
    int64_t now = esp_timer_get_time();
    int lowest = 100;
    for (int core = 0; core < 2; core++) {
        TaskStatus_t st;
        vTaskGetInfo(xTaskGetIdleTaskHandleForCore(core), &st, pdFALSE, eRunning);
        uint32_t d = st.ulRunTimeCounter - last_idle[core];
        last_idle[core] = st.ulRunTimeCounter;
        if (last_us) {
            int pct = (int)((int64_t)d * 100 / (now - last_us));
            if (pct < lowest) lowest = pct;
        }
    }
    bool first = !last_us;
    last_us = now;
    return first ? -1 : lowest;
}

/* Once a second: down by 30% when the line shows trouble (over 2% of
 * packets lost, more than half a second of video waiting in the stream,
 * or a frame that did not fit) or the CPU runs short (a core idle less than
 * 15%: voice must keep its headroom); up by 15% after 5 clean
 * seconds with both cores idle at least 25%. */
static void video_adapt(sess_t *s, qc_conn_t *c, int64_t now)
{
    if (now - s->rate_check_us < 1000000) return;
    s->rate_check_us = now;
    qc_stats_t st;
    qc_get_stats(c, &st);
    uint64_t sent = st.packets_sent - s->rate_last_sent, lost = st.packets_lost - s->rate_last_lost;
    s->rate_last_sent = st.packets_sent;
    s->rate_last_lost = st.packets_lost;
    /* All video not yet sent, earlier groups too: a new group starts at every
     * keyframe, so the current one alone missed it. */
    size_t backlog = qc_send_backlog(c, true);
    bool dropped = s->video_drops != s->rate_last_drops;
    s->rate_last_drops = s->video_drops;
    bool lossy = sent >= 50 && lost * 50 > sent;
    bool behind = backlog > s->video_rate / 8 / 2;
    int idle = min_idle_pct();
    bool busy = idle >= 0 && idle < IDLE_LOW_PCT;
    uint32_t old = s->video_rate;
    if (lossy || behind || dropped || busy) {
        s->video_rate = s->video_rate * 7 / 10 < RATE_MIN ? RATE_MIN : s->video_rate * 7 / 10;
        s->rate_clean_s = 0;
    } else if (idle >= 0 && idle < IDLE_OK_PCT) {
        s->rate_clean_s = 0;                           /* hold: not enough headroom to grow */
    } else if (++s->rate_clean_s >= RATE_CLEAN_S) {
        s->video_rate = s->video_rate * 115 / 100 > RATE_MAX ? RATE_MAX : s->video_rate * 115 / 100;
        s->rate_clean_s = 0;
    }
    if (s->video_rate != old) {
        ESP_LOGI(TAG, "video rate %lu -> %lu kbit/s (lost %llu of %llu, backlog %u B, idle %d%%%s)",
                 (unsigned long)(old / 1000), (unsigned long)(s->video_rate / 1000),
                 (unsigned long long)lost, (unsigned long long)sent, (unsigned)backlog, idle,
                 dropped ? ", frame dropped" : "");
        app_camera_set_bitrate(s->video_rate);
    }
}

/* While a call runs (ringing included, so the operator sees the visitor
 * before answering): publish `video`; each keyframe starts a new group on
 * its own subgroup stream, the frames after it follow as objects. A frame
 * that does not fit is dropped, and so is the rest of the group. */
/* The current group finished, it and the earlier ones close nicely or are
 * dropped after 3 s. */
static void video_groups_end(sess_t *s)
{
    if (!s->moq) return;
    if (s->video_stream >= 0) {
        moq_media_group_close(s->moq, s->video_stream);
        moq_linger(s->moq, s->video_stream);
    }
    for (int i = 0; i < s->video_old_n; i++) moq_linger(s->moq, s->video_old[i]);
    s->video_stream = -1;
    s->video_old_n = 0;
}

/* The slots in use, for the console's `perf`; and 5 s after a call,
 * once grace and clean-up are over, one line of what is left. */
static struct { moq_slots_t m; int own, peer; } s_slots;
static int64_t s_slots_us;

static void slots_tick(sess_t *s, qc_conn_t *c, int64_t now)
{
    if (now - s_slots_us >= 1000000) {
        s_slots_us = now;
        moq_slots(s->moq, &s_slots.m);
        qc_stream_counts(c, &s_slots.own, &s_slots.peer);
    }
    if (app_call_state() != CALL_IDLE) {
        s->call_over_us = -1;                          /* a call runs */
    } else if (s->call_over_us < 0) {
        s->call_over_us = now;                         /* it just ended */
    } else if (s->call_over_us > 0 && now - s->call_over_us >= 5000000) {
        s->call_over_us = 0;
        moq_slots_t m;
        int own, peer;
        moq_slots(s->moq, &m);
        qc_stream_counts(c, &own, &peer);
        bool left = m.media || m.subgroups || m.closing;
        ESP_LOG_LEVEL(left ? ESP_LOG_WARN : ESP_LOG_INFO, TAG,
                      "after the call: %s tracks %d of %d (control %d, requests %d, media %d, subgroups %d, other %d), "
                      "closing %d; streams ours %d, the relay's %d", left ? "left over," : "",
                      m.tracks, m.max, m.control, m.requests, m.media, m.subgroups, m.other, m.closing, own, peer);
    }
}

void app_moqt_slots(char *out, size_t cap)
{
    snprintf(out, cap, "tracks %d of %d (control %d, requests %d, media %d, subgroups %d, other %d), closing %d; "
             "streams ours %d, the relay's %d", s_slots.m.tracks, s_slots.m.max, s_slots.m.control,
             s_slots.m.requests, s_slots.m.media, s_slots.m.subgroups, s_slots.m.other, s_slots.m.closing,
             s_slots.own, s_slots.peer);
}

static void video_tick(sess_t *s, qc_conn_t *c, bool registered, int64_t now)
{
    /* With a camera, and if the desk takes our video. */
    bool on = registered && app_call_state() != CALL_IDLE && app_media_video_out();
    app_camera_set_active(on);
    video_frame_t f;
    if (!on) {
        /* The groups still being sent close nicely within 3 s, then
         * they are dropped (forgotten, each held 1 MB until the
         * session ended) */
        video_groups_end(s);
        if (s->video_pub >= 0) moq_media_done(s->moq, s->video_pub);
        s->video_pub = -1;
        return;
    }
    moq_pub_state_t ps = s->video_pub >= 0 ? moq_media_state(s->moq, s->video_pub) : MOQ_PUB_NONE;
    if (ps != MOQ_PUB_LIVE && ps != MOQ_PUB_WAITING && now - s->video_pub_try_us >= PUB_RETRY_US) {
        char track[32];
        snprintf(track, sizeof(track), "video.%llx", (unsigned long long)s->tag);
        video_groups_end(s);                           /* of the publish before */
        s->video_pub = moq_media_publish(s->moq, track, VIDEO_ALIAS);
        s->video_pub_try_us = now;
        s->video_wait_key = true;
    }
    /* During a move, the leaving session carries our video until ours is live. */
    sess_t *t = ps == MOQ_PUB_LIVE ? s : NULL;
    if (!t && s_leaving && s_leaving->video_pub >= 0 &&
        moq_media_state(s_leaving->moq, s_leaving->video_pub) == MOQ_PUB_LIVE) t = s_leaving;
    if (t == s && s_leaving && s_leaving->video_stream >= 0) video_groups_end(s_leaving);   /* ours took over */
    while (app_camera_take(&f)) {
        if (!t) {
            app_camera_free(&f);
            continue;
        }
        if (f.key) {
            qc_conn_t *tc = qc_drv_conn(t->drv);
            if (t->video_stream >= 0) {
                moq_media_group_close(t->moq, t->video_stream);
                if (t->video_old_n == 4) {                 /* the oldest: done or dropped */
                    qc_stream_cancel(tc, (uint64_t)t->video_old[0], 0);
                    memmove(t->video_old, t->video_old + 1, 3 * sizeof(t->video_old[0]));
                    t->video_old_n--;
                }
                t->video_old[t->video_old_n++] = t->video_stream;
            }
            /* More than 2 s of video waiting: the earlier groups are stale,
             * dropped with RESET_STREAM, so signals and the next picture are
             * not held up and no stream waits long for its header. */
            if (qc_send_backlog(tc, true) > (size_t)t->video_rate / 8 * 2) {
                for (int i = 0; i < t->video_old_n; i++) qc_stream_cancel(tc, (uint64_t)t->video_old[i], 0);
                ESP_LOGW(TAG, "video: %d earlier groups dropped, the line is behind", t->video_old_n);
                t->video_old_n = 0;
                t->video_drops++;
            }
            t->video_stream = moq_media_group_open(t->moq, t->video_pub, s->video_group++, VIDEO_STREAM_CAP);
            if (t->video_stream >= 0) qc_stream_set_low(tc, (uint64_t)t->video_stream);
            t->video_wait_key = t->video_stream < 0;
        }
        if (!t->video_wait_key && moq_media_group_write(t->moq, t->video_stream, f.ts48, f.data, f.len) != 0) {
            ESP_LOGW(TAG, "video frame of %u bytes does not fit; waiting for the next keyframe", (unsigned)f.len);
            t->video_wait_key = true;
            s->video_drops++;
        }
        app_camera_free(&f);
    }
    if (ps == MOQ_PUB_LIVE) video_adapt(s, c, now);
}

/* --- notes for the desks ------------------------------------------ */

#define NOTE_LEN 80
static QueueHandle_t s_notes;
static portMUX_TYPE s_notes_lock = portMUX_INITIALIZER_UNLOCKED;

/* From the button task and the test call (this task): made at
 * the first note, once, whichever task comes first. */
void app_moqt_notify(const char *text)
{
    if (!s_notes) {
        QueueHandle_t q = xQueueCreate(4, NOTE_LEN);
        bool used = false;
        portENTER_CRITICAL(&s_notes_lock);
        if (!s_notes && q) {
            s_notes = q;
            used = true;
        }
        portEXIT_CRITICAL(&s_notes_lock);
        if (q && !used) vQueueDelete(q);
    }
    if (!s_notes) return;
    char note[NOTE_LEN];
    snprintf(note, sizeof(note), "%s", text);
    if (xQueueSend(s_notes, note, 0) != pdTRUE) {      /* full: the oldest goes */
        char old[NOTE_LEN];
        xQueueReceive(s_notes, old, 0);
        xQueueSend(s_notes, note, 0);
    }
}

static int send_text(const char *text, size_t len, void *ctx)
{
    sess_t *s = ctx;
    if (!s->moq || moq_send_signal(s->moq, (const uint8_t *)text, len) != 0) return -1;
    s->signals_out++;
    show(s);
    return 0;
}

/* --- certificate renewal over the relay -------------
 *
 * When app_identity has a request ready (two thirds of the certificate's
 * lifetime passed) and no call runs: a waiting SUBSCRIBE for `<name>/cert`
 * first, then PUBLISH of `<name>/cert-request` and the request as its one
 * object (group 0, a subgroup stream): the PKCS#10 request with the current
 * certificate and the time, signed with the current key, made anew
 * for each attempt. daphnis's issuer service, watching the
 * core relay for cert-request tracks, answers on `cert` with one object:
 * 0 and the certificate, or 1 and the reason. Both tracks are dropped after
 * it; no waiting subscription stays. The new pair is used from the next
 * connection on. */

#define CERT_ALIAS        5
#define RENEW_WAIT_US     (15 * 1000000LL)  /* the issuer answers within 10 s */
#define RENEW_PUBLISH_US  (200 * 1000LL)    /* the wait goes out first */

static uint8_t s_req[APP_IDENTITY_RENEWAL_MAX];
static size_t s_req_len;
static uint8_t s_answer[1200];
static size_t s_answer_len;
static bool s_answer_done, s_answer_over;

static void on_cert(void *ctx, uint64_t group, size_t total, size_t offset, const uint8_t *d, size_t n)
{
    if (offset == 0) {
        s_answer_len = 0;
        s_answer_over = false;
    }
    if (offset + n > sizeof(s_answer)) {
        s_answer_over = true;
    } else {
        memcpy(s_answer + offset, d, n);
        s_answer_len = offset + n;
    }
    if (offset + n == total) s_answer_done = true;
}

static void renew_end(sess_t *s)
{
    if (s->cert_sub >= 0) moq_media_unsubscribe(s->moq, s->cert_sub);
    if (s->cert_pub >= 0) moq_media_done(s->moq, s->cert_pub);
    s->cert_sub = s->cert_pub = -1;
    s->renew_start_us = 0;
}

static void renew_tick(sess_t *s, bool registered, int64_t now)
{
    if (!s->renew_start_us) {
        if (!registered || app_call_state() != CALL_IDLE || s_next || s_leaving) return;
        s_req_len = app_identity_renewal_request(s_req, sizeof(s_req));
        if (!s_req_len) return;
        s_answer_len = 0;
        s_answer_done = s_answer_over = false;
        s->cert_pub = -1;
        s->cert_sent = false;
        s->cert_sub = moq_media_subscribe_parts(s->moq, "cert", on_cert, s);
        if (s->cert_sub < 0) {
            app_identity_renewal_failed("no subscription slot free");
            return;
        }
        s->renew_start_us = now;
        ESP_LOGI(TAG, "renewing the certificate over the relay (%u-byte request)", (unsigned)s_req_len);
        return;
    }
    if (s_answer_done) {
        if (s_answer_over) app_identity_renewal_failed("answer too long");
        else app_identity_renewal_answer(s_answer, s_answer_len);
        renew_end(s);
        return;
    }
    if (now - s->renew_start_us > RENEW_WAIT_US) {
        app_identity_renewal_failed(s->cert_sent ? "no answer in time" : "request not sent");
        renew_end(s);
        return;
    }
    if (s->cert_pub < 0 && now - s->renew_start_us >= RENEW_PUBLISH_US) {
        s->cert_pub = moq_media_publish(s->moq, "cert-request", CERT_ALIAS);
    }
    if (s->cert_pub >= 0 && !s->cert_sent) {
        moq_pub_state_t st = moq_media_state(s->moq, s->cert_pub);
        if (st == MOQ_PUB_REFUSED || st == MOQ_PUB_ENDED) {
            app_identity_renewal_failed("cert-request refused by the relay");
            renew_end(s);
        } else if (st == MOQ_PUB_LIVE) {
            int64_t id = moq_media_group_open(s->moq, s->cert_pub, 0, 2048);
            if (id >= 0 && moq_media_group_write(s->moq, id, 0, s_req, s_req_len) == 0) {
                moq_media_group_close(s->moq, id);
                s->cert_sent = true;
            } else if (id >= 0) {
                moq_media_group_close(s->moq, id);
            }
        }
    }
}

/* --- the directors from a core relay -----------------
 *
 * At a core relay reached from the configured addresses (no local relay,
 * no director answered): a subscription to `.relay/directors`, which the
 * relay serves itself. Each object is the whole list, in the form of a
 * director's answer; it replaces the saved list unless it is empty
 * (app_director). Refused ("no directors known"), it is asked again at
 * the next connect. */

#define DIR_LIST_MAX 8192

static char *s_dir_buf;                /* the object being taken, PSRAM */
static size_t s_dir_total, s_dir_have;
static uint64_t s_dir_group;
static const sess_t *s_dir_from;

static void dir_drop(const sess_t *s)
{
    if (s_dir_from != s) return;
    free(s_dir_buf);
    s_dir_buf = NULL;
    s_dir_from = NULL;
}

static void on_directors(void *ctx, uint64_t group, size_t total, size_t off, const uint8_t *d, size_t n)
{
    if (off == 0) {                    /* a newer list: an older one not yet whole is dropped */
        free(s_dir_buf);
        s_dir_buf = NULL;
        s_dir_from = ctx;
        s_dir_group = group;
        s_dir_total = total;
        s_dir_have = 0;
        if (total > DIR_LIST_MAX) {
            ESP_LOGW(TAG, "directors from the relay: %u bytes, more than %d; not taken", (unsigned)total, DIR_LIST_MAX);
            return;
        }
        s_dir_buf = heap_caps_malloc(total, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    if (!s_dir_buf || ctx != s_dir_from || group != s_dir_group || total != s_dir_total ||
        off != s_dir_have || n > total - off) return;
    memcpy(s_dir_buf + off, d, n);
    s_dir_have += n;
    if (s_dir_have < total) return;
    ESP_LOGI(TAG, "directors from the relay: group %llu, %u bytes", (unsigned long long)group, (unsigned)total);
    app_director_take_list(s_dir_buf, total);
    dir_drop(ctx);
}

static void dir_tick(sess_t *s, bool registered)
{
    if (!registered || !s->fixed || s->dir_asked) return;
    s->dir_asked = true;
    s->dir_sub = moq_relay_subscribe(s->moq, "directors", on_directors, s);
    if (s->dir_sub < 0) ESP_LOGW(TAG, "directors: no subscription slot free; asked again at the next connect");
    else ESP_LOGI(TAG, "at the configured core relay: asking it for the directors");
}

/* --- QUIC callbacks ---------------------------------------------------- */

static void on_stream(void *ctx, uint64_t id, const uint8_t *d, size_t n, bool fin)
{
    sess_t *s = ctx;
    if (s->moq) moq_on_stream_data(s->moq, id, d, n, fin);
}

static void on_datagram(void *ctx, const uint8_t *d, size_t n)
{
    sess_t *s = ctx;
    if (s->moq) moq_on_datagram(s->moq, d, n);
}

/* --- IPv6 or IPv4 ---------------------------------------------- */

static int64_t s_v6_rest_until_us, s_v6_rest_us = V6_REST_START_US;

/* IPv6 is worth a try: the relay has an IPv6 address, the doorbell a
 * global one, and IPv6 is not resting after a failed try. */
static bool v4_usable(void)
{
    net_if_status_t st;
    net_if_get_status(&st);
    return st.ip4.addr != 0;
}

static bool v6_usable(const char *a, int64_t now)
{
    if (!a || !a[0] || now < s_v6_rest_until_us) return false;
    /* A relay at a unique local address (fc00::/7) is on the LAN: our own
     * unique local address reaches it (local IPv6 test). */
    bool ula = (a[0] == 'f' || a[0] == 'F') && (a[1] == 'c' || a[1] == 'C' || a[1] == 'd' || a[1] == 'D');
    return net_if_has_ip6(ula);
}

static bool tick(qc_conn_t *c, void *ctx);

/* --- connect count ----------------------------------------------------- */

/* A relay refused our count as ahead of its clock: the next count starts
 * at its time + 590 s, below the last one (the one exception to "at least
 * the last count plus one", agreed with the relay network). 0: none. */
#define COUNT_AHEAD_REASON "connect count ahead of the clock"
#define COUNT_RESTART_MS   590000
static uint64_t s_count_restart;

/* A session that ended: was its count refused as ahead of the relay's clock? */
static void check_count_refused(sess_t *s, const char *reason, bool by_peer)
{
    if (!by_peer || !reason || strcmp(reason, COUNT_AHEAD_REASON) != 0) return;
    if (!s->has_relay_time) {
        ESP_LOGW(TAG, "count %llu refused as ahead of the relay's clock, which did not say its time",
                 (unsigned long long)s->count);
        return;
    }
    s_count_restart = s->relay_time_ms + COUNT_RESTART_MS;
    ESP_LOGW(TAG, "count %llu refused as ahead of the relay's clock; the next starts at %llu",
             (unsigned long long)s->count, (unsigned long long)s_count_restart);
}

/* A session the relay closed because of our certificate: its TLS alert in
 * the handshake (bad, revoked, ended, unknown, from an unknown issuer, or
 * none), or after a resumed handshake its MoQT refusal. Then the doorbell
 * enrolls again (app_identity_refused): with no time of its own it cannot
 * see that its certificate ran out while it was off. */
static void check_cert_refused(sess_t *s, qc_conn_t *c)
{
    bool by_peer, app;
    const char *why = qc_close_reason(c, &by_peer);
    uint64_t e = qc_close_error(c, &app);
    if (!by_peer) return;
    static const uint8_t alerts[] = { 42, 44, 45, 46, 48, 116 };
    bool refused = false;
    for (size_t i = 0; !app && i < sizeof(alerts); i++) refused |= e == 0x100 + alerts[i];
    if (app && why && (!strcmp(why, "no certificate") || !strcmp(why, "certificate expired"))) refused = true;
    if (!refused) return;
    char what[200];
    snprintf(what, sizeof(what), "%.96s 0x%llx %.64s", s->host, (unsigned long long)e, why ? why : "");
    app_identity_refused(what);
}

static uint64_t next_connect_count(void)
{
    nvs_handle_t h;
    uint64_t last = 0, now = (uint64_t)net_time_now_ms();
    if (nvs_open("doorbell", NVS_READWRITE, &h) == ESP_OK) {
        nvs_get_u64(h, "connc", &last);
        uint64_t next = s_count_restart ? s_count_restart : now > last ? now : last + 1;
        s_count_restart = 0;
        nvs_set_u64(h, "connc", next);
        nvs_commit(h);
        nvs_close(h);
        return next;
    }
    return now;
}

/* --- sessions and moves -------------------------------- */

static sess_t *free_slot(void)
{
    for (int i = 0; i < 2; i++) {
        sess_t *x = &s_pool[i];
        if (x != s_main && x != s_next && x != s_leaving) return x;
    }
    return NULL;
}

/* Where a session goes: an address now, the relay's IPv6 address for a
 * move later, its certificate's name, and the core to start on. */
typedef struct {
    const char *addr, *addr6, *host;
    uint16_t port, port6;
    bool v6, local;
    bool fixed;                  /* the configured core relay */
    int core;                    /* -1: any */
    int64_t handshake_limit_us;  /* 0: by the address family */
} target_t;

/* The target of a session that runs, for a new session at the same relay. */
static target_t same_relay(const sess_t *s)
{
    return (target_t){ .addr = s->addr, .port = s->port, .addr6 = s->addr6, .port6 = s->port6,
                       .host = s->host, .v6 = s->v6, .local = s->local, .fixed = s->fixed, .core = s->core };
}

/* Another relay for the NAT probe (app_keepalive.h): one a director named,
 * else the configured core relay, else its second address, at an address
 * and port of the session's family that are not the session's own. */
static bool probe_place(const sess_t *s, ka_place_t *o)
{
    const dir_answer_t *a = app_director_held();
    for (int i = 0; a && i < a->n_relays; i++) {
        const dir_place_t *p = &a->relays[i];
        const char *addr = s->v6 ? p->addr6 : p->addr4;
        uint16_t port = s->v6 ? p->port6 : p->port4;
        if (addr[0] && (strcmp(addr, s->addr) || port != s->port)) {
            *o = (ka_place_t){ .addr = addr, .host = p->name, .port = port, .v6 = s->v6 };
            return true;
        }
    }
    const char *addr = s->v6 ? s->id->relay_addr6 : s->id->relay_addr;
    if (addr && addr[0] && (strcmp(addr, s->addr) || s->id->relay_port != s->port)) {
        *o = (ka_place_t){ .addr = addr, .host = s->id->relay_host, .port = s->id->relay_port, .v6 = s->v6 };
        return true;
    }
    addr = s->v6 ? s->id->relay_addr6_2 : s->id->relay_addr_2;
    uint16_t port = s->id->relay_port_2 ? s->id->relay_port_2 : s->id->relay_port;
    if (addr && addr[0] && (strcmp(addr, s->addr) || port != s->port)) {
        *o = (ka_place_t){ .addr = addr, .host = s->id->relay_host, .port = port, .v6 = s->v6 };
        return true;
    }
    return false;
}

/* Prepares a session and opens its connection to the target. */
static bool sess_open(sess_t *s, const app_moqt_identity_t *id, const target_t *t, role_t role)
{
    const char *addr = t->addr, *host = t->host;
    uint16_t port = t->port;
    bool v6 = t->v6, local = t->local;
    memset(s, 0, sizeof(*s));
    s->id = id;
    s->role = role;
    s->role_since_us = esp_timer_get_time();
    s->voice_sub = s->voice_pub = s->desk_video_sub = -1;
    s->video_pub = -1;
    s->video_stream = -1;
    s->cert_sub = s->cert_pub = -1;
    s->dir_sub = -1;
    s->fixed = t->fixed;
    s->video_rate = RATE_START;
    s->count = next_connect_count();
    s->tag = s->count;
    s->v6 = v6;
    s->local = local;
    s->handshake_limit_us = t->handshake_limit_us ? t->handshake_limit_us :
                            v6 || local ? V6_HANDSHAKE_US : HANDSHAKE_LIMIT_US;
    snprintf(s->addr6, sizeof(s->addr6), "%s", t->addr6 ? t->addr6 : "");
    s->port6 = t->port6;
    s->core = t->core;
    s->v6_check_us = esp_timer_get_time() + V6_CHECK_US;
    snprintf(s->addr, sizeof(s->addr), "%s", addr);
    snprintf(s->host, sizeof(s->host), "%s", host);
    s->port = port;
    snprintf(s->state, sizeof(s->state), "connecting");
    size_t cert_len = app_identity_get(s->key, s->cert, sizeof(s->cert));
    uint32_t keep_ms, idle_ms;
    app_ka_for(local, v6, &keep_ms, &idle_ms);
    bool floor_only;
    int64_t check_ms = net_time_check_ms(&floor_only);
    s->cfgs = (qc_driver_config_t){
        .qc = {
            .server_name = s->host,           /* local: <name>.relay.<network>, from our issuer too */
            .server_cn = s->host,
            .server_old_name = NULL,
            .alpn = "moqt-18",
            .ca_der = id->ca, .ca_len = id->ca_len,
            .cert_der = s->cert, .cert_len = cert_len,
            .key = s->key,
            .idle_timeout_ms = idle_ms,
            .keep_alive_ms = keep_ms,              /* only our packets keep NAT open (app_keepalive.h) */
            .wall_clock_ms = check_ms,
            .wall_clock_is_floor = floor_only,     /* no agreed time yet: certificate ends only */
            .max_packet = CONFIG_APP_MAX_PACKET,   /* both ways, IPv4 and IPv6 */
            .to_core = t->core >= 0,               /* a director named the core */
            .core = t->core >= 0 ? (uint8_t)t->core : 0,
            .cb = { .stream_data = on_stream, .datagram = on_datagram, .ctx = s },
        },
        .port = port,
        /* the IP and UDP headers: 48 bytes over IPv6, 28 over IPv4 */
        .test_drop_above = CONFIG_APP_TEST_PATH_MTU ? CONFIG_APP_TEST_PATH_MTU - (v6 ? 48 : 28) : 0,
        .tick = tick,
        .tick_ctx = s,
        .tick_ms = TICK_IDLE_MS,
    };
    s->cfg = &s->cfgs;
    ipaddr_aton(addr, &s->cfgs.server);
    ESP_LOGI(TAG, "connecting to %s%s %s port %u as %s, connect count %llu, packets up to %u B, "
             "keep-alive %lu s", local ? "local relay " : "", host, addr, port, id->name,
             (unsigned long long)s->count, CONFIG_APP_MAX_PACKET, (unsigned long)(keep_ms / 1000));
    if (t->core >= 0) ESP_LOGI(TAG, "starting on its core %d", t->core);
    s->drv = qc_drv_open(&s->cfgs);
    return s->drv != NULL;
}

static void dir_drop(const sess_t *s);

static void sess_close(sess_t *s, qc_stats_t *st)
{
    dir_drop(s);
    qc_drv_free(s->drv, st);
    s->drv = NULL;
    moq_client_free(s->moq);
    s->moq = NULL;
}

/* A move, make before break: a second session while `from` runs. At the
 * same relay it says MOVE_OPTION and keeps `from`'s track names. */
static void start_move(sess_t *from, const target_t *t, bool same, const char *why, int64_t now)
{
    sess_t *n = free_slot();
    if (!n || s_next || s_leaving || now < from->move_retry_us) return;
    app_ka_stop("a move runs");                    /* two connections at most */
    ESP_LOGI(TAG, "%s: opening a second session, make before break%s", why,
             same ? " (MOVE_OPTION)" : "");
    if (!sess_open(n, from->id, t, ROLE_NEXT)) {
        ESP_LOGW(TAG, "move: no second session (resources); trying again in 2 s");
        from->move_retry_us = now + 2000000;
        return;
    }
    if (same) {
        n->move = true;
        n->tag = from->tag;
    }
    s_next = n;
    s_dedup_until_us = INT64_MAX;                      /* until the old one is gone, and 2 s */
}

/* The next session is registered: it takes over. */
static void promote(sess_t *n, int64_t now)
{
    sess_t *old = s_main;
    n->role = ROLE_MAIN;
    n->role_since_us = now;
    s_next = NULL;
    s_main = n;
    s_sessions++;
    app_update_hop();                  /* no `hello fw` on a hop */
    if (old) {
        old->role = ROLE_LEAVING;
        old->role_since_us = now;
        if (old->moq) moq_fetch_cancel(old->moq);      /* a firmware fetch starts again here */
        if (n->move && old->moq && n->moq) moq_set_out_group(n->moq, moq_out_group(old->moq));
        n->video_group = old->video_group;             /* the moved video track's groups keep rising */
        n->video_rate = old->video_rate;
        n->signals_in = old->signals_in;
        n->signals_out = old->signals_out;
        s_leaving = old;
    }
    n->alive_due = true;               /* publishes our signal track here at once, so it moves too */
    s_relay_kind = n->local ? "local" : "core";
    s_relay_cut_off = n->cut_off;
    app_ui_set_cut_off(n->cut_off);
    app_leds_set_cut_off(n->cut_off);
    ESP_LOGI(TAG, "moved: the new session (connect count %llu) takes over%s", (unsigned long long)n->count,
             app_call_state() != CALL_IDLE ? " during the call" : "");
    show(n);
}

/* The leaving session: carries what has not moved yet, then closes. */
static bool leaving_tick(sess_t *s, int64_t now)
{
    moq_tick(s->moq);
    sess_t *m = s_main;
    bool talking = app_call_state() == CALL_TALKING;
    bool video = app_call_state() != CALL_IDLE;
    bool ready = m && m->out_ok &&
                 (!talking || (m->voice_pub >= 0 && moq_media_state(m->moq, m->voice_pub) == MOQ_PUB_LIVE)) &&
                 (!video || (m->video_pub >= 0 && moq_media_state(m->moq, m->video_pub) == MOQ_PUB_LIVE));
    int64_t age = now - s->role_since_us;
    if ((ready && age > 1000000) || age > 5000000) {
        ESP_LOGI(TAG, "move: the old session closes after %lld ms%s", (long long)(age / 1000),
                 ready ? "" : ", not everything moved");
        return false;
    }
    return true;
}

static bool tick(qc_conn_t *c, void *ctx)
{
    sess_t *s = ctx;
    int64_t now = esp_timer_get_time();
    /* Cable out or link down: the session is gone, show it at once instead
     * of waiting out the idle timeout. */
    if (!net_if_is_up()) {
        s->link_lost = true;
        return false;
    }
    if (!qc_is_connected(c)) {
        /* give up a handshake after 10 s instead of the 30 s idle timeout */
        if (!s->start_us) s->start_us = now;
        return now - s->start_us < s->handshake_limit_us;
    }
    if (!s->moq) {
        s->connected_us = now;
        s->keep_ms = app_ka_connected(c, s->cfgs.qc.keep_alive_ms);
        static const moq_callbacks_t cb_template = { 0 };
        moq_callbacks_t cb = cb_template;
        cb.state = on_state;
        cb.signal = on_signal;
        cb.publish_result = on_publish_result;
        cb.goaway = on_goaway;
        cb.reach = on_reach;
        cb.ctx = s;
        s->moq = moq_client_new_move(c, s->id->name, s->count, s->tag, s->move, &cb);
        if (!s->moq) return false;
    }
    if (s->role == ROLE_LEAVING) return leaving_tick(s, now);
    moq_state_t st = moq_state(s->moq);
    if (st == MOQ_STATE_FAILED) {
        return false;
    }
    bool registered = st == MOQ_STATE_WAITING || st == MOQ_STATE_PUBLISHER;
    if (s->role == ROLE_NEXT) {
        moq_tick(s->moq);
        if (registered) promote(s, now);
        return true;
    }

    /* Moves, make before break. A GOAWAY: a new session at the same
     * relay, also during a call. Idle at the configured relay:
     * to a local relay once one is found, else from IPv4 to IPv6
     * once that is usable. */
    if (s_test_move && !s_next && !s_leaving) {
        s_test_move = false;
        target_t t = same_relay(s);
        start_move(s, &t, true, "test move", now);
    } else if (s->goaway && s->goaway_other) {
        /* The one address the relay gave (IPv6 only to a doorbell that came
         * over a global IPv6 address), tried every 2 s while it is usable,
         * until the old session ends; then the order from the top. */
        const dir_place_t *p = &s->goaway_to;
        bool v6 = v6_usable(p->addr6, now);
        if (v6 || (p->addr4[0] && v4_usable())) {
            target_t t = { .addr = v6 ? p->addr6 : p->addr4, .port = v6 ? p->port6 : p->port4,
                           .addr6 = p->addr6, .port6 = p->port6, .host = p->name, .v6 = v6, .core = p->core };
            start_move(s, &t, false, "GOAWAY to another relay", now);
        }
    } else if (s->goaway) {
        target_t t = same_relay(s);
        start_move(s, &t, true, "GOAWAY", now);
    } else if (!s->local && now >= s->v6_check_us) {
        s->v6_check_us = now + V6_CHECK_US;
        found_relay_t lr;
        if (app_call_state() == CALL_IDLE && app_discovery_found(&lr)) {
            static found_relay_t to;
            to = lr;
            target_t t = { .addr = to.addr, .port = to.port, .host = to.host, .v6 = to.v6, .local = true, .core = -1 };
            start_move(s, &t, false, "local relay found", now);
        } else if (!s->v6 && app_call_state() == CALL_IDLE && v6_usable(s->addr6, now)) {
            target_t t = same_relay(s);
            t.addr = s->addr6;
            t.port = s->port6;
            t.v6 = true;
            start_move(s, &t, true, "IPv6 usable", now);
        }
    }
    if (!s_next && !s_leaving && registered && !s->goaway) {
        ka_place_t other;
        bool have = probe_place(s, &other);
        if (app_ka_tick(c, s->local, s->v6, s->cfgs.qc.keep_alive_ms, app_call_state() == CALL_IDLE,
                        have ? &other : NULL, now)) {
            target_t t = same_relay(s);
            start_move(s, &t, true, "a new keep-alive", now);
        }
        uint32_t nat;
        bool probing;
        app_ka_status(s->v6, &nat, &probing);
        s_keep_ms = s->keep_ms;
        s_nat_ms = s->local ? 0 : nat;
        s_nat_probe = probing;
    }
    if (registered && !s_online) went_online();
    if (registered) app_update_confirm();           /* a new image is good */
    moq_tick(s->moq);
    app_update_tick(s->moq, s->count, registered, app_call_state() == CALL_IDLE, now, send_text, s);
    app_call_tick(now, registered, send_text, s);
    qc_stats_t qs;
    qc_get_stats(c, &qs);
    if (app_test_tick(now, registered, qs.srtt_us / 1000, send_text, s)) s->status_due = true;
    voice_tick(s, registered, now);
    video_tick(s, c, registered, now);
    slots_tick(s, c, now);
    renew_tick(s, registered, now);
    dir_tick(s, registered);
    char note[NOTE_LEN];
    if (registered && s_notes && xQueuePeek(s_notes, note, 0) == pdTRUE &&
        send_text(note, strlen(note), s) == 0) {
        xQueueReceive(s_notes, note, 0);
        s->status_due = true;                          /* e.g. the button's state changed */
    }
    if (registered && s->settings_due && !s->alive_due) {
        char msg[560] = "settings ";
        size_t n = app_settings_json(msg + 9, sizeof(msg) - 9);
        if (n && send_text(msg, 9 + n, s) == 0) s->settings_due = false;
    }
    if (registered && s->status_due && !s->alive_due && !s->settings_due) {
        char msg[1200] = "status ";
        size_t n = app_status_json(msg + 7, sizeof(msg) - 7);
        if (n && send_text(msg, 7 + n, s) == 0) s->status_due = false;
    }
    if (registered && s->media_due && !s->alive_due && !s->settings_due && !s->status_due) {
        char msg[256] = "media ";
        size_t n = app_media_desc(msg + 6, sizeof(msg) - 6);
        if (n && send_text(msg, 6 + n, s) == 0) s->media_due = false;
    }
    if (registered && s->alive_due) {
        s->alive_due = false;
        char msg[32];
        sig_t alive = { .kind = SIG_ALIVE, .number = ++s->alive };
        size_t n = sig_format(&alive, msg, sizeof(msg));
        if (n) send_text(msg, n, s);
    }
    return true;
}

/* --- task -------------------------------------------------------------- */

/* Wait while there is no session, still taking bell presses (kept until
 * the doorbell is registered again). */
static int no_send(const char *text, size_t len, void *ctx)
{
    return -1;
}

static void offline_wait(uint32_t ms)
{
    int64_t until = esp_timer_get_time() + (int64_t)ms * 1000;
    while (esp_timer_get_time() < until) {
        app_call_tick(esp_timer_get_time(), false, no_send, NULL);
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

/* Drives the sessions until the main one ends with no other to take over.
 * Returns that session, closed, its fields kept for the reconnect rules. */
static sess_t *run_sessions(qc_stats_t *st)
{
    while (1) {
        uint64_t next_us = UINT64_MAX;
        sess_t *list[3] = { s_main, s_next, s_leaving };
        for (int i = 0; i < 3; i++) {
            sess_t *x = list[i];
            if (!x || !x->drv || qc_drv_step(x->drv, &next_us)) continue;
            int64_t now = esp_timer_get_time();
            if (x == s_leaving) {
                sess_close(x, NULL);
                s_leaving = NULL;
                s_dedup_until_us = now + 2000000;
            } else if (x == s_next) {
                bool by_peer;
                const char *why = qc_close_reason(qc_drv_conn(x->drv), &by_peer);
                check_count_refused(x, why, by_peer);
                check_cert_refused(x, qc_drv_conn(x->drv));
                ESP_LOGW(TAG, "move: the second session ended before it registered; the first stays");
                if (x->local && !x->connected_us) app_discovery_rest();
                if (x->v6 && !x->local && !x->connected_us) {
                    s_v6_rest_until_us = now + s_v6_rest_us;
                    s_v6_rest_us = s_v6_rest_us * 2 > V6_REST_MAX_US ? V6_REST_MAX_US : s_v6_rest_us * 2;
                }
                sess_close(x, NULL);
                s_next = NULL;
                s_dedup_until_us = now + 2000000;
                if (s_main) s_main->move_retry_us = now + 2000000;
            } else if (x == s_main && s_next) {
                /* The old one went before the new one registered (the
                 * relay's GOAWAY time ran out): the new one takes over. */
                ESP_LOGW(TAG, "move: the old session ended first");
                sess_close(x, NULL);
                s_main = NULL;
                promote(s_next, now);
            } else if (x == s_main) {
                if (s_leaving) {
                    sess_close(s_leaving, NULL);
                    s_leaving = NULL;
                }
                app_ka_stop("the session ended");
                sess_t *ended = s_main;
                bool peer;
                const char *r = qc_close_reason(qc_drv_conn(ended->drv), &peer);
                check_count_refused(ended, r, peer);
                check_cert_refused(ended, qc_drv_conn(ended->drv));
                snprintf(ended->why, sizeof(ended->why), "%s%s%s", !r ? "ended" : peer ? "closed by the relay" : "closed here",
                         r && *r ? ": " : "", r ? r : "");
                dir_drop(ended);
                qc_drv_free(ended->drv, st);
                ended->drv = NULL;
                moq_client_free(ended->moq);
                ended->moq = NULL;
                s_main = NULL;
                return ended;
            }
        }
        app_ka_step(&next_us);
        if (s_main || s_next) qc_drv_wait(next_us);
    }
}

/* --- where to connect -------------------------------------------------
 *
 * The owner's order: a local relay found on the network; if there is none
 * or it cannot be reached, the relays a director names, in its order;
 * if no director answers or none of its relays can be reached, the
 * configured core relay. Each over IPv6 first when usable. A try that
 * reaches no relay goes on to the next at once; once the order is used
 * up, or a session ends, the doorbell waits as before and starts again
 * at the top. A director's answer is held as long as it says. */

typedef enum { STEP_LOCAL, STEP_DIRECTOR, STEP_CORE, STEP_DONE } step_t;
static step_t s_step = STEP_LOCAL;
static int s_try;                      /* in STEP_DIRECTOR: relay * 2 + (0 IPv6, 1 IPv4) */

static void director_idle(void)
{
    app_call_tick(esp_timer_get_time(), false, no_send, NULL);
}

/* The next place to try, or false once the order is used up. */
static bool next_target(const app_moqt_identity_t *id, target_t *t, const char **kind)
{
    static found_relay_t lr;
    int64_t now = esp_timer_get_time();
    if (s_step == STEP_LOCAL) {
        s_step = STEP_DIRECTOR;
        s_try = 0;
        if (app_discovery_found(&lr)) {
            *t = (target_t){ .addr = lr.addr, .port = lr.port, .host = lr.host, .v6 = lr.v6, .local = true,
                             .core = -1 };
            *kind = "local";
            return true;
        }
    }
    if (s_step == STEP_DIRECTOR) {
        const dir_answer_t *a = app_director_answer(director_idle);
        while (a && s_try < 2 * a->n_relays) {
            const dir_place_t *p = &a->relays[s_try / 2];
            bool v6 = s_try % 2 == 0;
            s_try++;
            if (v6 ? !v6_usable(p->addr6, now) : !(p->addr4[0] && v4_usable())) continue;
            *t = (target_t){ .addr = v6 ? p->addr6 : p->addr4, .port = v6 ? p->port6 : p->port4,
                             .addr6 = p->addr6, .port6 = p->port6, .host = p->name, .v6 = v6,
                             .core = p->core, .handshake_limit_us = V6_HANDSHAKE_US };
            *kind = "core";
            return true;
        }
        s_step = STEP_CORE;
    }
    if (s_step == STEP_CORE) {
        s_step = STEP_DONE;
        bool v6 = v6_usable(id->relay_addr6, now);
        *t = (target_t){ .addr = v6 ? id->relay_addr6 : id->relay_addr, .port = id->relay_port,
                         .addr6 = id->relay_addr6, .port6 = id->relay_port, .host = id->relay_host, .v6 = v6,
                         .fixed = true, .core = -1 };
        *kind = "core";
        return true;
    }
    return false;
}

void app_moqt_run(const app_moqt_identity_t *id)
{
    /* The session above all media tasks: it mostly waits on the network,
     * and when it falls behind, video piles up in the QUIC buffers. */
    vTaskPrioritySet(NULL, 8);
    app_ka_init(id);
    uint32_t window = WINDOW_START_MS;
    while (1) {
        while (!net_if_is_up()) {                     /* time comes with the relay's SETUP */
            offline_wait(500);
        }
        app_camera_set_bitrate(RATE_START);
        target_t t;
        const char *kind = "";
        if (!next_target(id, &t, &kind)) {             /* not after STEP_CORE: it resets below */
            s_step = STEP_LOCAL;
            continue;
        }
        bool from_core_step = s_step == STEP_DONE;     /* the configured core relay */
        s_relay_kind = kind;
        s_relay_cut_off = false;
        app_ui_set_cut_off(false);
        app_leds_set_cut_off(false);
        sess_t *s = &s_pool[0];
        s_sessions++;
        if (!sess_open(s, id, &t, ROLE_MAIN)) {
            ESP_LOGE(TAG, "no session (resources)");
            offline_wait(1000);
            continue;
        }
        s_main = s;
        show(s);
        if (CONFIG_APP_TEST_PATH_MTU) {
            ESP_LOGW(TAG, "test: path MTU %d, larger packets are not sent", CONFIG_APP_TEST_PATH_MTU);
        }
        qc_stats_t st;
        s = run_sessions(&st);
        int64_t lasted_ms = s->connected_us ? (esp_timer_get_time() - s->connected_us) / 1000 : 0;
        app_voice_set_active(false);
        app_camera_set_active(false);
        app_call_on_desk_lost(esp_timer_get_time());
        if (s_online) {
            went_offline(s->goaway ? "GOAWAY, ended before the move" :
                         s->link_lost ? "network link down" : s->why);
        }

        if (s->goaway) {
            ESP_LOGI(TAG, "GOAWAY: the session ended before a new one took over; reconnecting now");
            s_step = STEP_LOCAL;
            continue;
        }
        if (s->link_lost) {
            s_step = STEP_LOCAL;
            ESP_LOGW(TAG, "network link lost: session ended, reconnecting once it is back");
            snprintf(s->state, sizeof(s->state), "link lost");
            debug_overlay_printf(STATUS_LINE, "MOQT link lost");
            continue;                                  /* waits for the link and an address */
        }
        if (s->local && !s->connected_us) {
            app_discovery_rest();                      /* not reached: a director next */
            continue;
        }
        if (!from_core_step && !s->connected_us) {
            ESP_LOGW(TAG, "%s not reached; the next in order", s->host);
            continue;                                  /* the director's next relay, or the core */
        }
        if (s->v6 && !s->connected_us) {
            /* IPv6 did not reach the relay: IPv4 at once, IPv6 rests. */
            s_v6_rest_until_us = esp_timer_get_time() + s_v6_rest_us;
            ESP_LOGW(TAG, "no session over IPv6; IPv4 now, IPv6 again in %lld min",
                     (long long)(s_v6_rest_us / 60000000));
            s_v6_rest_us = s_v6_rest_us * 2 > V6_REST_MAX_US ? V6_REST_MAX_US : s_v6_rest_us * 2;
            s_step = STEP_CORE;                        /* the core again, over IPv4 */
            continue;
        }
        if (s->v6) s_v6_rest_us = V6_REST_START_US;   /* IPv6 worked */
        s_step = STEP_LOCAL;                           /* after the wait: the order from the top */
        if (lasted_ms > 60000) window = WINDOW_START_MS;
        uint32_t wait = esp_random() % window;
        ESP_LOGW(TAG, "session ended after %lld s; next try in %lu ms (window %lu ms)",
                 (long long)(lasted_ms / 1000), (unsigned long)wait, (unsigned long)window);
        debug_overlay_printf(STATUS_LINE, "MOQT lost, retry in %lus", (unsigned long)(wait / 1000));
        window = window * 2 > WINDOW_MAX_MS ? WINDOW_MAX_MS : window * 2;
        offline_wait(wait);
    }
}
