#include "app_hw.h"

#include "bsp/esp-bsp.h"
#include "driver/i2c_master.h"
#include "esp_log.h"

static const char *TAG = "hw";

#define PROBE_MS        50
#define PROBE_TRIES     3               /* one missed answer must not turn a display off until the next start */
#define ADDR_BACKLIGHT  0x45            /* the panel's controller */
#define ADDR_TOUCH_A    0x5D            /* GT911, depending on its start-up */
#define ADDR_TOUCH_B    0x14
#define ADDR_OV5647     0x36
#define ADDR_ES8311     0x18

static bool s_display, s_camera, s_codec;

static bool here(i2c_master_bus_handle_t bus, uint16_t addr)
{
    for (int i = 0; i < PROBE_TRIES; i++) {
        if (i2c_master_probe(bus, addr, PROBE_MS) == ESP_OK) return true;
    }
    return false;
}

/* The OV5647's chip ID, registers 0x300A and 0x300B: 0x56 0x47. */
static bool ov5647_once(i2c_master_bus_handle_t bus, bool *other)
{
    i2c_device_config_t c = { .dev_addr_length = I2C_ADDR_BIT_LEN_7, .device_address = ADDR_OV5647, .scl_speed_hz = 100000 };
    i2c_master_dev_handle_t dev;
    if (i2c_master_bus_add_device(bus, &c, &dev) != ESP_OK) return false;
    uint8_t reg[2] = { 0x30, 0x0A }, id[2] = { 0, 0 };
    bool ok = i2c_master_transmit_receive(dev, reg, 2, &id[0], 1, PROBE_MS) == ESP_OK;
    reg[1] = 0x0B;
    ok = ok && i2c_master_transmit_receive(dev, reg, 2, &id[1], 1, PROBE_MS) == ESP_OK;
    i2c_master_bus_rm_device(dev);
    if (ok && (id[0] != 0x56 || id[1] != 0x47)) {
        ESP_LOGW(TAG, "a camera at 0x36 says %02x%02x, not an OV5647: not used", id[0], id[1]);
        *other = true;
        return false;
    }
    return ok;
}

static bool ov5647(i2c_master_bus_handle_t bus)
{
    bool other = false;
    for (int i = 0; i < PROBE_TRIES && !other; i++) {
        if (ov5647_once(bus, &other)) return true;
    }
    return false;
}

void app_hw_detect(void)
{
    if (bsp_i2c_init() != ESP_OK) {
        ESP_LOGE(TAG, "no I2C bus: nothing found");
        return;
    }
    i2c_master_bus_handle_t bus = bsp_i2c_get_handle();
    s_display = here(bus, ADDR_BACKLIGHT) || here(bus, ADDR_TOUCH_A) || here(bus, ADDR_TOUCH_B);
    s_camera = here(bus, ADDR_OV5647) && ov5647(bus);
    s_codec = here(bus, ADDR_ES8311);
    ESP_LOGI(TAG, "found: display %s, camera %s, speaker and microphone %s",
             s_display ? "yes" : "no", s_camera ? "yes" : "no", s_codec ? "yes" : "no");
}

bool app_hw_display(void) { return s_display; }
bool app_hw_camera(void) { return s_camera; }
bool app_hw_codec(void) { return s_codec; }
