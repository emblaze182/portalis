#include "app_console.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app_settings.h"
#include "app_status.h"
#include "app_test.h"
#include "app_ui.h"
#include "app_moqt.h"
#include "app_keepalive.h"
#include "app_call.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "esp_pm.h"
#include "esp_clk_tree.h"
#include "esp_timer.h"
#include "driver/uart.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/usb_serial_jtag_ll.h"

static const char *TAG = "console";

#define CMD_LINE_MAX 600
#define POLL_MS  20
#define PW_TRIES     3                         /* wrong passwords in a row, then */
#define PW_WAIT_US   (30 * 1000000LL)          /* `settings set` waits this long */

static int s_pw_wrong;
static int64_t s_pw_locked_until;

typedef struct {
    char buf[CMD_LINE_MAX];
    size_t len;
} line_t;

/* `perf [seconds]`: CPU per task and per core over a window, memory now
 * and at its lowest, the CPU clock (pass 3 of the review: measure first). */
#define PERF_TASKS 48
static void perf(int seconds)
{
    static TaskStatus_t a[PERF_TASKS], b[PERF_TASKS];
    uint32_t ta, tb;
    UBaseType_t na = uxTaskGetSystemState(a, PERF_TASKS, &ta);
    vTaskDelay(pdMS_TO_TICKS(seconds * 1000));
    UBaseType_t nb = uxTaskGetSystemState(b, PERF_TASKS, &tb);
    uint32_t total = tb - ta;                          /* run-time units of one core */
    if (!total) return;
    uint32_t cpu_hz = 0;
    esp_clk_tree_src_get_freq_hz(SOC_MOD_CLK_CPU, ESP_CLK_TREE_SRC_FREQ_PRECISION_CACHED, &cpu_hz);
    printf("perf over %d s, CPU %lu MHz (100%% = one core)\n", seconds, (unsigned long)(cpu_hz / 1000000));
    for (UBaseType_t i = 0; i < nb; i++) {
        uint32_t before = 0;
        for (UBaseType_t j = 0; j < na; j++) {
            if (a[j].xHandle == b[i].xHandle) before = a[j].ulRunTimeCounter;
        }
        uint32_t d = b[i].ulRunTimeCounter - before;
        unsigned pct10 = (unsigned)((uint64_t)d * 1000 / total);
        if (pct10 >= 2) {
            int core = b[i].xCoreID == tskNO_AFFINITY ? -1 : (int)b[i].xCoreID;
            printf("  %-18s core %2d  %3u.%u%%  stack left %lu\n", b[i].pcTaskName, core, pct10 / 10, pct10 % 10,
                   (unsigned long)b[i].usStackHighWaterMark);
        }
    }
#if CONFIG_PM_PROFILING
    esp_pm_dump_locks(stdout);
#endif
    printf("  internal RAM free %u kB (lowest %u kB), PSRAM free %u kB (lowest %u kB)\n",
           (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
           (unsigned)(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL) / 1024),
           (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024),
           (unsigned)(heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM) / 1024));
    char slots[200];
    app_moqt_slots(slots, sizeof(slots));
    printf("  slots: %s\n", slots);
}

static void command(char *line)
{
    while (*line == ' ') line++;
    size_t n = strlen(line);
    while (n && (line[n - 1] == ' ' || line[n - 1] == '\r')) line[--n] = '\0';
    if (!n) return;
    char json[1200];
    if (strcmp(line, "status") == 0) {
        app_status_json(json, sizeof(json));
        printf("status %s\n", json);
    } else if (strcmp(line, "settings") == 0) {
        app_settings_json(json, sizeof(json));
        printf("settings %s\n", json);
    } else if (strncmp(line, "settings set ", 13) == 0) {
        /* settings set <password> {...}: saving needs the password */
        char *pw = line + 13;
        while (*pw == ' ') pw++;
        char *body = strchr(pw, ' ');
        int64_t now = esp_timer_get_time();
        if (now < s_pw_locked_until) {
            printf("settings: wait %lld s (wrong passwords)\n", (long long)((s_pw_locked_until - now) / 1000000 + 1));
            fflush(stdout);
            return;
        }
        if (*pw == '{' || !body) {
            printf("settings: password needed: settings set <password> {...}\n");
            fflush(stdout);
            return;
        }
        *body++ = '\0';
        bool ok = app_settings_password_ok(pw);
        memset(pw, 0, strlen(pw));
        if (!ok) {
            if (++s_pw_wrong >= PW_TRIES) {
                s_pw_wrong = 0;
                s_pw_locked_until = now + PW_WAIT_US;
            }
            ESP_LOGW(TAG, "settings set: wrong password");
            printf("settings: wrong password\n");
            fflush(stdout);
            return;
        }
        s_pw_wrong = 0;
        char err[48];
        if (app_settings_set_json(body, strlen(body), err, sizeof(err))) {
            app_settings_json(json, sizeof(json));
            printf("settings %s\n", json);
        } else {
            printf("settings: %s\n", err);
        }
    } else if (strncmp(line, "perf", 4) == 0 && (line[4] == '\0' || line[4] == ' ')) {
        int sec = line[4] ? atoi(line + 5) : 5;
        perf(sec < 1 ? 1 : sec > 60 ? 60 : sec);
    } else if (strcmp(line, "ring") == 0) {
        app_call_press();
        printf("ring: as a bell press (test)\n");
    } else if (strcmp(line, "test") == 0) {
        app_test_request();
        printf("test: a test call as soon as the doorbell is idle\n");
    } else if (strcmp(line, "move") == 0) {
        /* Test of make before break: as if the relay sent GOAWAY. */
        app_moqt_test_move();
        printf("move: a new session at the same relay, make before break\n");
    } else if (strcmp(line, "nat forget") == 0) {
        app_ka_forget();
        printf("nat forget: the NAT's timeout is learned again (test)\n");
    } else if (strcmp(line, "restart") == 0) {
        if (app_call_state() == CALL_IDLE) {
            printf("restarting\n");
            fflush(stdout);
            vTaskDelay(pdMS_TO_TICKS(300));
            app_ui_before_restart();
            esp_restart();
        }
        printf("restart: not during a call\n");
    } else {
        printf("commands: status | perf [s] | test | ring | settings | settings set <password> {\"speaker\":80} | restart | move | nat forget\n");
    }
    fflush(stdout);
}

static void feed(line_t *l, const uint8_t *d, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (d[i] == '\n') {
            l->buf[l->len] = '\0';
            command(l->buf);
            l->len = 0;
        } else if (l->len < CMD_LINE_MAX - 1) {
            l->buf[l->len++] = (char)d[i];
        }
    }
}

static void console_task(void *arg)
{
    static line_t usb, uart;
    uint8_t d[64];
    bool have_uart = uart_driver_install(UART_NUM_0, 1024, 0, 0, NULL, 0) == ESP_OK;
    while (1) {
        while (usb_serial_jtag_ll_rxfifo_data_available()) {
            int n = usb_serial_jtag_ll_read_rxfifo(d, sizeof(d));
            if (n <= 0) break;
            feed(&usb, d, (size_t)n);
        }
        if (have_uart) {
            int n = uart_read_bytes(UART_NUM_0, d, sizeof(d), 0);
            if (n > 0) feed(&uart, d, (size_t)n);
        }
        vTaskDelay(pdMS_TO_TICKS(POLL_MS));
    }
}

esp_err_t app_console_init(void)
{
    ESP_LOGI(TAG, "type \"settings\" here for the settings");
    return xTaskCreate(console_task, "console", 6144, NULL, 2, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}
