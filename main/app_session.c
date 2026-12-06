/*
 * The doorbell's session task: waits for the network and the time, gets
 * the identity ready (enrolment until it has a certificate), runs the
 * boot tests if they are built in, then holds the MoQT session with the
 * relay for good (app_moqt_run).
 */
#include "app_session.h"

#include "app_debug_overlay.h"
#include "app_identity.h"
#include "app_moqt.h"
#include "app_tls_test.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "net_if.h"
#include "net_time.h"
#include "sdkconfig.h"

#define STATUS_LINE  10
/* The relay and provisioning server; the test server if not set. */
#define SERVER_V4    (CONFIG_APP_SERVER_V4[0] ? CONFIG_APP_SERVER_V4 : CONFIG_APP_NET_TEST_SERVER_V4)

static void session_task(void *arg)
{
    debug_overlay_printf(STATUS_LINE, "TLS  waiting for the network");
    while (!net_if_is_up()) {                          /* time comes from the relay */
        vTaskDelay(pdMS_TO_TICKS(500));
    }
    app_identity_init();                               /* until enrolled */
    app_tls_test_run();                                /* the boot tests, if built in */

    static char relay_host[96];
    app_identity_server_name(relay_host, sizeof(relay_host), CONFIG_APP_RELAY_NAME, "core-relay");
    size_t ca_len;
    const uint8_t *ca = app_identity_ca(&ca_len);
    static app_moqt_identity_t mid;
    mid = (app_moqt_identity_t){
        .name = app_identity_name(),
        .ca = ca, .ca_len = ca_len,
        .relay_addr = SERVER_V4,
        .relay_addr6 = CONFIG_APP_SERVER_V6,
        .relay_addr_2 = CONFIG_APP_SERVER_V4_2,
        .relay_addr6_2 = CONFIG_APP_SERVER_V6_2,
        .relay_port_2 = CONFIG_APP_SERVER_PORT_2,
        .relay_port = CONFIG_APP_RELAY_PORT,
        .relay_host = relay_host,
    };
    app_moqt_run(&mid);                                /* never returns */
}

esp_err_t app_session_start(void)
{
    BaseType_t ok = xTaskCreate(session_task, "session", 20 * 1024, NULL, 4, NULL);
    return ok == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}
