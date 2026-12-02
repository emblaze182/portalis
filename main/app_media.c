#include "app_media.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app_call.h"
#include "app_hw.h"
#include "cJSON.h"
#include "esp_log.h"

static const char *TAG = "media";

#define AUDIO       "opus/16000/1"
#define VIDEO_OUT   "avc1.42E01F/1280x960/15/10000"   /* the camera's H.264 */
#define VIDEO_IN    "jpeg/800x480/15"                  /* the panel; no H.264 decoder on the P4 */

/* The desk's description in the call `s_peer_call`. */
static uint32_t s_peer_call;
static bool s_peer_known;
static bool s_peer_takes_h264, s_peer_sends_jpeg, s_peer_sends_audio;

size_t app_media_desc(char *out, size_t cap)
{
    char send[128] = "", take[96] = "";
    bool audio = app_hw_codec();
    snprintf(send, sizeof(send), "%s%s%s",
             audio ? "\"audio\":\"" AUDIO "\"" : "",
             audio && app_hw_camera() ? "," : "",
             app_hw_camera() ? "\"video\":\"" VIDEO_OUT "\"" : "");
    snprintf(take, sizeof(take), "%s%s%s",
             audio ? "\"audio\":[\"" AUDIO "\"]" : "",
             audio && app_hw_display() ? "," : "",
             app_hw_display() ? "\"video\":[\"" VIDEO_IN "\"]" : "");
    int n = snprintf(out, cap, "{\"v\":1,\"send\":{%s},\"take\":{%s}}", send, take);
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

/* Does a list (or one string) hold a format with this codec prefix? */
static bool has_codec(const cJSON *v, const char *prefix)
{
    size_t k = strlen(prefix);
    if (cJSON_IsString(v)) return strncmp(v->valuestring, prefix, k) == 0;
    const cJSON *e;
    cJSON_ArrayForEach(e, v) {
        if (cJSON_IsString(e) && strncmp(e->valuestring, prefix, k) == 0) return true;
    }
    return false;
}

void app_media_on_signal(const uint8_t *d, size_t n)
{
    const char *t = (const char *)d;
    size_t w = n >= 7 && memcmp(t, "answer ", 7) == 0 ? 7 : n >= 5 && memcmp(t, "call ", 5) == 0 ? 5 : 0;
    /* `<word> <call> {...}` exactly as sig_parse takes it: 8 lower-case hex
     * digits and a space. Anything else is no signal, and must not touch
     * what the current call agreed. */
    if (!w || n < w + 10 || t[w + 8] != ' ') return;   /* no description: an older desk */
    uint32_t call = 0;
    for (int i = 0; i < 8; i++) {
        char c = t[w + i];
        if (c >= '0' && c <= '9') call = call * 16 + (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') call = call * 16 + (uint32_t)(c - 'a' + 10);
        else return;
    }
    /* An `answer` is for the current call only. A `call` starts a new one,
     * unless we talk already: then it is refused as busy (app_call.c) and
     * its description must not replace the current call's. */
    bool current = call == app_call_id();
    if (!current && (w == 7 || app_call_state() == CALL_TALKING)) return;
    const char *json = t + w + 9;
    if (*json != '{') return;
    cJSON *o = cJSON_ParseWithLength(json, n - (size_t)(json - t));
    if (!cJSON_IsObject(o)) {
        cJSON_Delete(o);
        return;
    }
    const cJSON *send = cJSON_GetObjectItemCaseSensitive(o, "send");
    const cJSON *take = cJSON_GetObjectItemCaseSensitive(o, "take");
    s_peer_call = call;
    s_peer_known = true;
    s_peer_takes_h264 = has_codec(cJSON_GetObjectItemCaseSensitive(take, "video"), "avc1");
    s_peer_sends_jpeg = has_codec(cJSON_GetObjectItemCaseSensitive(send, "video"), "jpeg");
    s_peer_sends_audio = has_codec(cJSON_GetObjectItemCaseSensitive(send, "audio"), "opus");
    cJSON_Delete(o);
    ESP_LOGI(TAG, "call %08lx: the desk takes %s, sends %s", (unsigned long)call,
             s_peer_takes_h264 ? "our video" : "no video", s_peer_sends_jpeg ? "pictures" : "no pictures");
}

static bool peer_here(void)
{
    return s_peer_known && s_peer_call == app_call_id();
}

bool app_media_video_out(void)
{
    return app_hw_camera() && (!peer_here() || s_peer_takes_h264);
}

bool app_media_video_in(void)
{
    return app_hw_display() && (!peer_here() || s_peer_sends_jpeg);
}

bool app_media_voice_in(void)
{
    return peer_here() && s_peer_sends_audio;
}
