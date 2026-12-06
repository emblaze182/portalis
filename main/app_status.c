#include "app_status.h"

#include <stdbool.h>
#include <string.h>
#include <time.h>
#include "cJSON.h"
#include "app_button.h"
#include "app_moqt.h"
#include "app_hw.h"
#include "app_media.h"
#include "app_test.h"
#include "esp_app_desc.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "sdkconfig.h"


const char *app_status_reset_reason(void)
{
    switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "power on";
    case ESP_RST_EXT: return "reset pin";
    case ESP_RST_SW: return "restart";
    case ESP_RST_PANIC: return "crash";
    case ESP_RST_INT_WDT: case ESP_RST_TASK_WDT: case ESP_RST_WDT: return "watchdog";
    case ESP_RST_BROWNOUT: return "brownout";
    case ESP_RST_USB: return "usb";
    case ESP_RST_JTAG: return "jtag";
    default: return "other";
    }
}

/* UTC as "2026-11-26T18:37:59Z", null when not known. */
static void add_time(cJSON *o, const char *key, int64_t ms)
{
    char t[24] = "";
    time_t sec = (time_t)(ms / 1000);
    struct tm tm;
    if (ms > 0 && gmtime_r(&sec, &tm)) strftime(t, sizeof(t), "%Y-%m-%dT%H:%M:%SZ", &tm);
    if (t[0]) cJSON_AddStringToObject(o, key, t);
    else cJSON_AddNullToObject(o, key);
}

size_t app_status_json(char *out, size_t cap)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return 0;
    cJSON_AddNumberToObject(o, "v", 1);
    cJSON_AddStringToObject(o, "firmware", esp_app_get_description()->version);
    cJSON_AddStringToObject(o, "setup", CONFIG_APP_BOARD_NAME);
    cJSON_AddBoolToObject(o, "display", app_hw_display());      /* found at start */
    cJSON_AddBoolToObject(o, "camera", app_hw_camera());
    char media[200];
    if (app_media_desc(media, sizeof(media))) {                 /* a copy, for display */
        cJSON *m = cJSON_Parse(media);
        if (m) cJSON_AddItemToObject(o, "media", m);
    }
    cJSON_AddStringToObject(o, "relay", app_moqt_relay());
    cJSON_AddStringToObject(o, "button_state", app_button_state());
    /* the connection record */
    app_moqt_status_t st;
    app_moqt_status(&st);
    cJSON_AddNumberToObject(o, "up_s", (double)(esp_timer_get_time() / 1000000));
    cJSON_AddStringToObject(o, "reset", app_status_reset_reason());
    add_time(o, "online_since", st.online_at_ms);
    cJSON_AddNumberToObject(o, "drops", st.drops);
    if (st.keep_alive_ms) cJSON_AddNumberToObject(o, "keep_alive_s", (double)st.keep_alive_ms / 1000);
    if (st.nat_ms) cJSON_AddNumberToObject(o, "nat_s", (double)st.nat_ms / 1000);
    if (st.nat_probe) cJSON_AddBoolToObject(o, "nat_probe", true);
    cJSON_AddNumberToObject(o, "off_s", (double)(st.off_total_ms / 1000));
    if (st.drops) {
        cJSON *d = cJSON_AddObjectToObject(o, "last_drop");
        if (d) {
            add_time(d, "at", st.drop_at_ms);
            cJSON_AddNumberToObject(d, "off_s", (double)(st.drop_off_ms / 1000));
            cJSON_AddStringToObject(d, "why", st.drop_why);
        }
    }
    /* the periodic test call */
    app_test_status_t t;
    app_test_status(&t);
    if (t.running) cJSON_AddStringToObject(o, "test", "running");
    else cJSON_AddNumberToObject(o, "test_next_s", (double)t.next_in_s);
    cJSON_AddBoolToObject(o, "test_failing", t.failing);
    if (t.done) {
        cJSON *l = cJSON_AddObjectToObject(o, "test_last");
        if (l) {
            add_time(l, "at", t.last_at_ms);
            cJSON_AddBoolToObject(l, "ok", t.last_ok);
            if (t.last_quality > 0) cJSON_AddNumberToObject(l, "quality", (double)((int)(t.last_quality * 100 + 0.5f)) / 100);
            if (!t.last_ok) cJSON_AddStringToObject(l, "why", t.last_why);
        }
    }
    bool ok = cJSON_PrintPreallocated(o, out, (int)cap, false);
    cJSON_Delete(o);
    return ok ? strlen(out) : 0;
}
