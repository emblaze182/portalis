#include <math.h>
#include <string.h>
#include "app_debug_overlay.h"
#include "app_voice.h"
#include "app_settings.h"
#include "bsp/esp-bsp.h"
#include "driver/i2s_std.h"
#include "esp_afe_config.h"
#include "esp_afe_sr_iface.h"
#include "esp_afe_sr_models.h"
#include "model_path.h"
#include "esp_codec_dev.h"
#include "esp_codec_dev_defaults.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_pm.h"
#include "esp_opus_dec.h"
#include "esp_opus_enc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

static const char *TAG = "voice";

#define RATE            16000
#define FRAME_SAMPLES   320               /* 20 ms at 16 kHz */
#define TS_PER_FRAME    960               /* 20 ms at 48 kHz */
#define TX_QUEUE        8
#define RX_QUEUE        12
#define JITTER_FRAMES   2                 /* start playing with 40 ms buffered */
#define SPEAKER_VOLUME  100               /* 90 in bring-up; louder now */
#define MIC_GAIN_DB     33.0f
#define STATUS_LINE     8
/* Front end: AEC and NS from esp-sr's SR pipeline,
 * WebRTC AGC set by hand (its defaults, 9 dB and -3 dBFS, lifted a quiet
 * room to a hiss), no VAD. */
/* AGC maximum gain: the agc_gain_db setting, default 12 (was 6: the
 * microphone was too quiet). */
#define AGC_TARGET_DBFS    3       /* -3 dBFS (was -6) */

typedef struct {
    uint64_t group;
    uint16_t len;
    uint8_t data[VOICE_PACKET_MAX];
} rx_packet_t;

static esp_codec_dev_handle_t s_codec;
static const esp_afe_sr_iface_t *s_afe;
static esp_afe_sr_data_t *s_afe_data;
static void *s_enc, *s_dec;
static QueueHandle_t s_txq, s_rxq;
static volatile bool s_active;
static voice_stats_t s_stats;
/* Levels for the log, per second (integers: the P4 has no double FPU):
 * index 0 microphone, 1 echo reference, 2 front end output. */
static int64_t s_sum[3], s_sq[3];
static uint32_t s_n[3];
static uint32_t s_rx_n, s_rx_bytes, s_tx_n;

static void level_add(int k, const int16_t *x, int n, int step)
{
    for (int i = 0; i < n; i++) {
        int32_t v = x[i * step];
        s_sum[k] += v;
        s_sq[k] += v * v;
    }
    s_n[k] += n;
}

/* --- codec ------------------------------------------------------------- */

static esp_err_t codec_init(void)
{
    ESP_ERROR_CHECK(bsp_i2c_init());
    i2s_chan_handle_t tx = NULL, rx = NULL;
    i2s_chan_config_t chan = I2S_CHANNEL_DEFAULT_CONFIG(CONFIG_BSP_I2S_NUM, I2S_ROLE_MASTER);
    chan.auto_clear = true;
    ESP_ERROR_CHECK(i2s_new_channel(&chan, &tx, &rx));
    i2s_std_config_t std = {
        .clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(RATE),
        .slot_cfg = I2S_STD_PHILIP_SLOT_DEFAULT_CONFIG(I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_STEREO),
        .gpio_cfg = {
            .mclk = BSP_I2S_MCLK, .bclk = BSP_I2S_SCLK, .ws = BSP_I2S_LCLK,
            .dout = BSP_I2S_DOUT, .din = BSP_I2S_DSIN,
        },
    };
    ESP_ERROR_CHECK(i2s_channel_init_std_mode(tx, &std));
    ESP_ERROR_CHECK(i2s_channel_init_std_mode(rx, &std));
    ESP_ERROR_CHECK(i2s_channel_enable(tx));
    ESP_ERROR_CHECK(i2s_channel_enable(rx));

    audio_codec_i2s_cfg_t i2s_cfg = { .port = CONFIG_BSP_I2S_NUM, .tx_handle = tx, .rx_handle = rx };
    const audio_codec_data_if_t *data_if = audio_codec_new_i2s_data(&i2s_cfg);
    audio_codec_i2c_cfg_t i2c_cfg = {
        .port = BSP_I2C_NUM, .addr = ES8311_CODEC_DEFAULT_ADDR, .bus_handle = bsp_i2c_get_handle(),
    };
    const audio_codec_ctrl_if_t *ctrl_if = audio_codec_new_i2c_ctrl(&i2c_cfg);
    const audio_codec_gpio_if_t *gpio_if = audio_codec_new_gpio();
    es8311_codec_cfg_t es = {
        .ctrl_if = ctrl_if,
        .gpio_if = gpio_if,
        .codec_mode = ESP_CODEC_DEV_WORK_MODE_BOTH,
        .pa_pin = BSP_POWER_AMP_IO,
        .use_mclk = true,
        .hw_gain = { .pa_voltage = 5.0, .codec_dac_voltage = 3.3 },
        .no_dac_ref = false,          /* right ADC channel = DAC: the echo reference */
    };
    const audio_codec_if_t *codec_if = es8311_codec_new(&es);
    esp_codec_dev_cfg_t dev = { .dev_type = ESP_CODEC_DEV_TYPE_IN_OUT, .codec_if = codec_if, .data_if = data_if };
    s_codec = esp_codec_dev_new(&dev);
    if (!s_codec) return ESP_FAIL;
    esp_codec_dev_sample_info_t fs = { .bits_per_sample = 16, .channel = 2, .sample_rate = RATE };
    if (esp_codec_dev_open(s_codec, &fs) != ESP_CODEC_DEV_OK) return ESP_FAIL;
    esp_codec_dev_set_out_vol(s_codec, SPEAKER_VOLUME);
    esp_codec_dev_set_in_gain(s_codec, MIC_GAIN_DB);
    return ESP_OK;
}

/* --- front end and Opus ------------------------------------------------ */

static esp_err_t afe_init(void)
{
    /* Neural noise suppression (nsnet2) comes from the `model` partition;
     * without it the WebRTC one. */
    srmodel_list_t *models = esp_srmodel_init("model");
    if (!models) ESP_LOGW(TAG, "no model partition: WebRTC noise suppression");
    /* AFE_TYPE_SR, not VC: the VC pipeline's extra noise stage put a steady
     * -25 dBFS hiss on a quiet microphone. */
    afe_config_t *cfg = afe_config_init("MR", models, AFE_TYPE_SR, AFE_MODE_LOW_COST);
    if (!cfg) return ESP_FAIL;
    cfg->aec_init = true;
    cfg->ns_init = true;
    cfg->vad_init = false;
    cfg->agc_init = true;
    /* Low cost: the high-performance AEC kept core 1 busy once video ran. */
    cfg->aec_mode = AEC_MODE_VOIP_LOW_COST;
    cfg->afe_linear_gain = 1.0f;
    cfg->agc_mode = AFE_AGC_MODE_WEBRTC;
    /* The maximum gain is the agc_gain_db setting, read here at
     * start: the front end takes it only when it is made, so a change
     * applies after a restart. Sound quality first: the AGC stays in the
     * front end, where it adapts all the time, also between calls. */
    settings_t set;
    app_settings_get(&set);
    cfg->agc_compression_gain_db = set.agc_gain_db;
    ESP_LOGI(TAG, "AGC in the front end: max gain %d dB, target -%d dBFS", set.agc_gain_db, AGC_TARGET_DBFS);
    cfg->agc_target_level_dbfs = AGC_TARGET_DBFS;
    cfg->memory_alloc_mode = AFE_MEMORY_ALLOC_MORE_PSRAM;
    cfg->afe_perferred_core = 1;
    cfg->afe_perferred_priority = 6;
    s_afe = esp_afe_handle_from_config(cfg);
    s_afe_data = s_afe ? s_afe->create_from_config(cfg) : NULL;
    afe_config_free(cfg);
    if (!s_afe_data) return ESP_FAIL;
    s_afe->print_pipeline(s_afe_data);
    ESP_LOGI(TAG, "front end: feed %d samples x %d channels, fetch %d samples, %d Hz",
             s_afe->get_feed_chunksize(s_afe_data), s_afe->get_feed_channel_num(s_afe_data),
             s_afe->get_fetch_chunksize(s_afe_data), s_afe->get_samp_rate(s_afe_data));
    return ESP_OK;
}

static esp_err_t opus_init(void)
{
    esp_opus_enc_config_t ec = ESP_OPUS_ENC_CONFIG_DEFAULT();
    ec.sample_rate = RATE;
    ec.channel = 1;
    ec.bits_per_sample = 16;
    ec.bitrate = 24000;
    ec.frame_duration = ESP_OPUS_ENC_FRAME_DURATION_20_MS;
    ec.application_mode = ESP_OPUS_ENC_APPLICATION_VOIP;
    ec.complexity = 5;
    ec.enable_fec = true;
    ec.enable_dtx = false;          /* a continuous stream */
    ec.enable_vbr = true;
    if (esp_opus_enc_open(&ec, sizeof(ec), &s_enc) != ESP_AUDIO_ERR_OK) return ESP_FAIL;
    esp_opus_dec_cfg_t dc = {
        .sample_rate = RATE, .channel = 1,
        .frame_duration = ESP_OPUS_DEC_FRAME_DURATION_20_MS, .self_delimited = false,
    };
    if (esp_opus_dec_open(&dc, sizeof(dc), &s_dec) != ESP_AUDIO_ERR_OK) return ESP_FAIL;
    return ESP_OK;
}

/* --- capture: I2S -> front end ----------------------------------------- */

/* The front end works only while it is wanted (app_voice_set_warm): it took
 * 40% of core 1 with no call (pass 3). The microphone is still read, so
 * I2S keeps running and the echo reference stays in step. */
static volatile bool s_warm;

void app_voice_set_warm(bool on)
{
    /* Full CPU speed while the front end runs: it must keep up with 16 kHz. */
    static esp_pm_lock_handle_t lock;
    if (!lock) esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "voice", &lock);
    if (on == s_warm) return;
    ESP_LOGI(TAG, "front end %s", on ? "on" : "off");
    if (lock) {
        if (on) esp_pm_lock_acquire(lock);
        else esp_pm_lock_release(lock);
    }
    s_warm = on;
}

static void feed_task(void *arg)
{
    int chunk = s_afe->get_feed_chunksize(s_afe_data);
    int ch = s_afe->get_feed_channel_num(s_afe_data);
    int16_t *buf = heap_caps_malloc(chunk * ch * sizeof(int16_t), MALLOC_CAP_INTERNAL);
    while (1) {
        if (esp_codec_dev_read(s_codec, buf, chunk * ch * sizeof(int16_t)) != ESP_CODEC_DEV_OK) continue;
        if (!s_warm && !s_active) continue;
        if (s_active) {
            level_add(0, buf, chunk, ch);
            level_add(1, buf + 1, chunk, ch);
        }
        s_afe->feed(s_afe_data, buf);
    }
}

/* --- front end -> Opus -> send queue ------------------------------------ */

/* During a call every 20 ms frame is encoded and queued. */
static void encode_task(void *arg)
{
    static int16_t frame[FRAME_SAMPLES];
    static voice_packet_t pkt;
    int filled = 0;
    bool was_active = false;
    uint64_t seq = 0;            /* packets sent: the group ID (daphnis 7.3) */
    int64_t t0 = esp_timer_get_time();
    while (1) {
        if (!s_warm && !s_active) {                    /* nothing fed: nothing to fetch */
            was_active = false;
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }
        afe_fetch_result_t *res = s_afe->fetch(s_afe_data);
        if (!res || res->ret_value == ESP_FAIL) continue;
        if (!s_active) {
            was_active = false;
            continue;
        }
        if (!was_active) {                             /* a call starts: a fresh encoder */
            was_active = true;
            filled = 0;
            esp_opus_enc_reset(s_enc);
        }
        int n = res->data_size / sizeof(int16_t);
        const int16_t *in = res->data;
        level_add(2, in, n, 1);
        while (n > 0) {
            int take = FRAME_SAMPLES - filled < n ? FRAME_SAMPLES - filled : n;
            memcpy(frame + filled, in, take * sizeof(int16_t));
            filled += take;
            in += take;
            n -= take;
            if (filled < FRAME_SAMPLES) break;
            filled = 0;
            esp_audio_enc_in_frame_t ein = { .buffer = (uint8_t *)frame, .len = sizeof(frame) };
            esp_audio_enc_out_frame_t eout = { .buffer = pkt.data, .len = sizeof(pkt.data) };
            if (esp_opus_enc_process(s_enc, &ein, &eout) != ESP_AUDIO_ERR_OK) continue;
            pkt.seq = seq++;
            pkt.ts48 = (uint64_t)((esp_timer_get_time() - t0) * 48 / 1000);
            pkt.ts48 -= pkt.ts48 % TS_PER_FRAME;
            pkt.len = (uint16_t)eout.encoded_bytes;
            s_tx_n++;
            if (xQueueSend(s_txq, &pkt, 0) != pdTRUE) s_stats.overruns++;
        }
    }
}

/* --- chime ------------------------------------------------------------- */

/* Sounds for the visitor, made here instead of stored, and mixed
 * into the speaker signal so the echo reference stays exact:
 * - "bing bong" at every ring: two soft bell notes, E5 then C5, each with a
 *   little second harmonic and an exponential fade;
 * - a short beep when the audio opens (the call is answered);
 * - a double beep for attention, every 14 s while talking, when the desk
 *   asks for it;
 * - while the bell is held, before it rings: an electric bell, "rrriiing".
 */
#define CHIME_RATE      16000
#define CHIME_SAMPLES   (CHIME_RATE * 13 / 10)        /* 1.3 s */
#define CHIME_SECOND    (CHIME_RATE * 45 / 100)       /* the second note at 0.45 s */
#define CHIME_AMP       7000.0f                       /* about -14 dBFS at the peak */
#define BEEP_SAMPLES    (CHIME_RATE * 15 / 100)       /* 150 ms */
#define BEEP_HZ         880.0f
#define ATT_BEEP        (CHIME_RATE / 10)             /* attention: 100 ms beep, 100 ms gap, 100 ms beep */
#define ATT_SAMPLES     (3 * ATT_BEEP)
#define ATT_HZ          1000.0f

#define HOLD_AMP        6000.0f                       /* peak about -15 dBFS: near the chime, well audible */
#define HOLD_BELL_HZ    950.0f                        /* the bell; a soft ring, not a shrill one */
#define HOLD_STRIKE     (CHIME_RATE / 18)             /* the hammer: 18 strikes a second */
#define HOLD_ATTACK     32                            /* each strike rises over 2 ms: no hard click */
#define HOLD_FADE       (1.0f / 480.0f)               /* in and out over about 30 ms */

enum { SOUND_NONE, SOUND_CHIME, SOUND_BEEP, SOUND_ATTENTION };

/* The hold ring. */
static volatile bool s_hold;

void app_voice_hold_ring(bool on)
{
    s_hold = on;
}

/* An electric bell: a hammer strikes 18 times a second; each strike rings
 * three bell partials (1, 2.76, 5.4 times the bell, the upper ones quieter
 * and shorter so it does not shrill) that die away into the next strike, so
 * the strikes run together into one "rrriiing". */
static const float s_part_ratio[3] = { 1.0f, 2.76f, 5.4f };
static const float s_part_amp[3] = { 1.0f, 0.30f, 0.07f };
static const float s_part_tau[3] = { 0.045f, 0.025f, 0.012f };   /* seconds to 1/e */

/* Adds the hold ring to `mono`, fading in and out so it never clicks. */
static void hold_mix(int16_t *mono)
{
    static bool ready;
    static float decay[3], phase[3], env[3], gain;
    static int t;
    bool on = s_hold;
    if (!on && gain <= 0.0f) {
        t = 0;
        for (int k = 0; k < 3; k++) phase[k] = env[k] = 0.0f;
        return;
    }
    if (!ready) {
        for (int k = 0; k < 3; k++) decay[k] = expf(-1.0f / (s_part_tau[k] * CHIME_RATE));
        ready = true;
    }
    for (int i = 0; i < FRAME_SAMPLES; i++) {
        gain += ((on ? 1.0f : 0.0f) - gain) * HOLD_FADE;
        if (!on && gain < 0.001f) gain = 0.0f;
        int s_in = t % HOLD_STRIKE;
        float v = 0.0f;
        for (int k = 0; k < 3; k++) {
            if (s_in < HOLD_ATTACK) env[k] += (1.0f - env[k]) * (3.0f / HOLD_ATTACK);
            else env[k] *= decay[k];
            phase[k] += 2.0f * (float)M_PI * HOLD_BELL_HZ * s_part_ratio[k] / CHIME_RATE;
            if (phase[k] > 2.0f * (float)M_PI) phase[k] -= 2.0f * (float)M_PI;
            v += s_part_amp[k] * env[k] * sinf(phase[k]);
        }
        t++;
        int32_t x = mono[i] + (int32_t)(gain * v * (HOLD_AMP / 1.37f));
        mono[i] = x > 32767 ? 32767 : x < -32768 ? -32768 : (int16_t)x;
    }
}

static volatile int s_sound_req;

void app_voice_chime(void)
{
    s_sound_req = SOUND_CHIME;
}

void app_voice_beep(void)
{
    s_sound_req = SOUND_BEEP;
}

void app_voice_attention(void)
{
    s_sound_req = SOUND_ATTENTION;
}

static float chime_note(float hz, int n)
{
    float t = (float)n / CHIME_RATE;
    float attack = n < 80 ? n / 80.0f : 1.0f;                       /* 5 ms */
    float env = attack * expf(-t / 0.28f);
    float w = 2.0f * (float)M_PI * hz * t;
    return env * (sinf(w) + 0.25f * sinf(2.0f * w));
}

/* A tone of `len` samples with 10 ms in and out, so it does not click. */
static float beep(int n, int len, float hz)
{
    float edge = n < 160 ? n / 160.0f : n > len - 160 ? (len - n) / 160.0f : 1.0f;
    return edge * sinf(2.0f * (float)M_PI * hz * n / CHIME_RATE);
}

/* Adds the next frame of the sound playing to `mono`. */
static void sound_mix(int16_t *mono, int *sound, int *pos)
{
    int req = s_sound_req;
    if (req != SOUND_NONE) {
        s_sound_req = SOUND_NONE;
        *sound = req;
        *pos = 0;
    }
    if (*sound == SOUND_NONE) return;
    int len = *sound == SOUND_CHIME ? CHIME_SAMPLES : *sound == SOUND_BEEP ? BEEP_SAMPLES : ATT_SAMPLES;
    for (int i = 0; i < FRAME_SAMPLES && *pos < len; i++, (*pos)++) {
        float v;
        if (*sound == SOUND_CHIME) {
            v = chime_note(659.25f, *pos);
            if (*pos >= CHIME_SECOND) v += chime_note(523.25f, *pos - CHIME_SECOND);
        } else if (*sound == SOUND_BEEP) {
            v = 0.8f * beep(*pos, BEEP_SAMPLES, BEEP_HZ);
        } else {
            int k = *pos % (2 * ATT_BEEP);                 /* beep, gap, beep */
            v = k < ATT_BEEP ? 0.8f * beep(k, ATT_BEEP, ATT_HZ) : 0.0f;
        }
        int32_t x = mono[i] + (int32_t)(v * CHIME_AMP);
        mono[i] = x > 32767 ? 32767 : x < -32768 ? -32768 : (int16_t)x;
    }
    if (*pos >= len) *sound = SOUND_NONE;
}

/* --- receive queue -> Opus -> speaker ----------------------------------- */

static void play_task(void *arg)
{
    int16_t mono[FRAME_SAMPLES];
    int16_t stereo[FRAME_SAMPLES * 2];
    rx_packet_t p;
    bool playing = false;
    uint64_t last_group = 0;
    bool have_last = false;
    int sound = SOUND_NONE, sound_pos = 0;
    while (1) {
        if (!playing && uxQueueMessagesWaiting(s_rxq) >= JITTER_FRAMES) playing = true;
        bool got = playing && xQueueReceive(s_rxq, &p, 0) == pdTRUE;
        if (got) {
            if (have_last && p.group > last_group + 1 && p.group - last_group < 50) {
                s_stats.lost += (uint32_t)(p.group - last_group - 1);
            }
            last_group = p.group;
            have_last = true;
            esp_audio_dec_in_raw_t raw = { .buffer = p.data, .len = p.len };
            esp_audio_dec_out_frame_t out = { .buffer = (uint8_t *)mono, .len = sizeof(mono) };
            esp_audio_dec_info_t info;
            if (esp_opus_dec_decode(s_dec, &raw, &out, &info) != ESP_AUDIO_ERR_OK ||
                out.decoded_size != sizeof(mono)) {
                memset(mono, 0, sizeof(mono));
            }
            s_stats.played++;
        } else {
            /* Nothing to play: silence, and fill the jitter buffer again.
             * The speaker keeps running so the echo reference stays in time. */
            if (playing && uxQueueMessagesWaiting(s_rxq) == 0) playing = false;
            memset(mono, 0, sizeof(mono));
        }
        sound_mix(mono, &sound, &sound_pos);
        hold_mix(mono);
        for (int i = 0; i < FRAME_SAMPLES; i++) stereo[2 * i] = stereo[2 * i + 1] = mono[i];
        esp_codec_dev_write(s_codec, stereo, sizeof(stereo));   /* paces this task: 20 ms */
    }
}

static float level_db(int k)
{
    float mean = (float)s_sum[k] / s_n[k];
    return 10 * log10f((float)s_sq[k] / s_n[k] - mean * mean + 1e-3f) - 90.3f;
}

static void stats_task(void *arg)
{
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        if (s_active && s_n[0] && s_n[2]) {
            ESP_LOGI(TAG, "mic %.0f ref %.0f out %.0f dBFS | tx %lu rx %lu (%lu B avg)",
                     level_db(0), level_db(1), level_db(2), (unsigned long)s_tx_n, (unsigned long)s_rx_n,
                     (unsigned long)(s_rx_n ? s_rx_bytes / s_rx_n : 0));
        }
        memset(s_sum, 0, sizeof(s_sum));
        memset(s_sq, 0, sizeof(s_sq));
        memset(s_n, 0, sizeof(s_n));
        s_rx_n = s_rx_bytes = s_tx_n = 0;
        debug_overlay_printf(STATUS_LINE, "VOICE %s | sent %lu | played %lu lost %lu",
                             s_active ? "on" : "off", (unsigned long)s_stats.sent,
                             (unsigned long)s_stats.played, (unsigned long)s_stats.lost);
    }
}

/* --- public ------------------------------------------------------------ */

esp_err_t app_voice_init(void)
{
    s_txq = xQueueCreate(TX_QUEUE, sizeof(voice_packet_t));
    s_rxq = xQueueCreate(RX_QUEUE, sizeof(rx_packet_t));
    if (!s_txq || !s_rxq) return ESP_ERR_NO_MEM;
    esp_err_t err = codec_init();
    if (err == ESP_OK) err = afe_init();
    if (err == ESP_OK) err = opus_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "voice init failed");
        debug_overlay_printf(STATUS_LINE, "VOICE init FAILED");
        return err;
    }
    xTaskCreatePinnedToCore(feed_task, "voice_feed", 16 * 1024, NULL, 7, NULL, 1);
    xTaskCreatePinnedToCore(encode_task, "voice_enc", 24 * 1024, NULL, 6, NULL, 0);
    xTaskCreatePinnedToCore(play_task, "voice_play", 24 * 1024, NULL, 7, NULL, 0);
    xTaskCreate(stats_task, "voice_stats", 3072, NULL, 2, NULL);
    ESP_LOGI(TAG, "ready: 16 kHz, echo reference from the ES8311 DAC");
    return ESP_OK;
}

void app_voice_set_active(bool on)
{
    if (on == s_active) return;
    s_active = on;
    xQueueReset(s_txq);
    xQueueReset(s_rxq);
    if (on) {
        ESP_LOGI(TAG, "voice on");
    } else {
        ESP_LOGI(TAG, "voice off: sent %lu, played %lu, lost %lu, late %lu, overruns %lu",
                 (unsigned long)s_stats.sent, (unsigned long)s_stats.played,
                 (unsigned long)s_stats.lost, (unsigned long)s_stats.late, (unsigned long)s_stats.overruns);
    }
}

bool app_voice_take(voice_packet_t *p)
{
    if (xQueueReceive(s_txq, p, 0) != pdTRUE) return false;
    s_stats.sent++;
    return true;
}

void app_voice_play(uint64_t group, uint64_t ts48, bool has_ts, const uint8_t *data, size_t len)
{
    if (!s_active || len == 0 || len > VOICE_PACKET_MAX) return;
    s_rx_n++;
    s_rx_bytes += len;
    rx_packet_t p = { .group = group, .len = (uint16_t)len };
    memcpy(p.data, data, len);
    if (xQueueSend(s_rxq, &p, 0) != pdTRUE) {
        s_stats.late++;                                /* buffer full: drop the oldest */
        rx_packet_t old;
        xQueueReceive(s_rxq, &old, 0);
        xQueueSend(s_rxq, &p, 0);
    }
    (void)ts48;
    (void)has_ts;
}

void app_voice_get_stats(voice_stats_t *s)
{
    *s = s_stats;
}

/* Speaker volume and microphone gain from the settings, live. */
void app_voice_set_levels(int speaker, int mic_db)
{
    if (!s_codec) return;
    esp_codec_dev_set_out_vol(s_codec, speaker);
    esp_codec_dev_set_in_gain(s_codec, (float)mic_db);
    ESP_LOGI(TAG, "speaker %d, microphone %d dB", speaker, mic_db);
}
