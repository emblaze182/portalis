#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include "app_camera.h"
#include "app_debug_overlay.h"
#include "app_video.h"
#include "bsp/esp-bsp.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_video_device.h"
#include "driver/i2c_master.h"
#include "app_backlight.h"
#include "app_hw.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "linux/videodev2.h"

static const char *TAG = "camera";

/* The sensor's full field with 2x2 binning at 15 fps; the ISP's
 * YUV420 goes straight into the H.264 encoder, every frame. */
#define WIDTH          1280
#define HEIGHT         960
#define FPS            15
#define I_PERIOD       15             /* a keyframe every second */
#define BITRATE        4000000        /* start; the MoQT task adapts it */
#define MIN_QP         22
#define MAX_QP         40
#define CAM_BUFFERS    3
#define QUEUE_FRAMES   6
#define STATUS_LINE    11

static int s_cam = -1, s_enc = -1;
static uint8_t *s_cam_buf[CAM_BUFFERS];
static uint8_t *s_enc_buf;
static QueueHandle_t s_q;
static volatile bool s_active;
static volatile uint32_t s_rate_want = BITRATE, s_rate = BITRATE;
static video_stats_t s_stats;
static uint32_t s_t_enc, s_t_n;          /* encoding time, summed, for the log */
/* --- ambient light --------------------------------------------- */

static volatile uint32_t s_luma;         /* mean picture brightness, 0..255 */

/* The ISP's YUV420 comes in groups of three bytes, a chroma byte and two
 * luma bytes; a thin sample of every frame's luma, once a second. */
static void sample_luma(const uint8_t *f, size_t n)
{
    uint32_t sum = 0, k = 0;
    for (size_t i = 1; i < n; i += 3 * 331) {
        sum += f[i];
        k++;
    }
    s_luma = k ? sum / k : 0;
}

/* The OV5647 sets its own exposure and gain; the video driver does not
 * report them, so they are read from the sensor over the shared I2C bus. */
static i2c_master_dev_handle_t s_sensor_i2c;

static int sensor_reg(uint16_t reg)
{
    if (!s_sensor_i2c) {
        i2c_device_config_t c = { .dev_addr_length = I2C_ADDR_BIT_LEN_7, .device_address = 0x36, .scl_speed_hz = 100000 };
        if (i2c_master_bus_add_device(bsp_i2c_get_handle(), &c, &s_sensor_i2c) != ESP_OK) return -1;
    }
    uint8_t a[2] = { reg >> 8, reg & 0xff }, v;
    return i2c_master_transmit_receive(s_sensor_i2c, a, 2, &v, 1, 50) == ESP_OK ? v : -1;
}

/* The exposure and gain registers, read until two reads agree: the sensor
 * changes them while it adjusts, and a read across a change gave a value
 * that is neither the old nor the new one. */
static bool read_exposure(int r[5])
{
    static const uint16_t regs[5] = { 0x3500, 0x3501, 0x3502, 0x350a, 0x350b };
    int prev[5];
    for (int attempt = 0; attempt < 4; attempt++) {
        for (int i = 0; i < 5; i++) {
            r[i] = sensor_reg(regs[i]);
            if (r[i] < 0) return false;
        }
        if (attempt > 0 && memcmp(r, prev, sizeof(prev)) == 0) return true;
        memcpy(prev, r, sizeof(prev));
    }
    return false;                                      /* still moving: no reading this second */
}

/* Light = brightness / (exposure lines x gain): independent of the
 * camera's automatic exposure. Gives it to the backlight. */
static void measure_light(int tick)
{
    int r[5];
    if (!read_exposure(r)) return;
    int e0 = r[0], e1 = r[1], e2 = r[2], g0 = r[3], g1 = r[4];
    long lines = ((long)(e0 & 0x0f) << 12) | (e1 << 4) | (e2 >> 4);
    float gain = (float)(((g0 & 3) << 8) | g1) / 16.0f;
    if (lines < 1 || gain < 1.0f) return;
    float light = (float)s_luma / ((float)lines * gain);
    app_backlight_ambient(light);
    if (tick % 10 == 0) {
        float lo, med, hi;
        app_backlight_light_stats(&lo, &med, &hi);
        ESP_LOGI(TAG, "light %.5f (luma %lu, %ld lines, gain %.1f), last 10 s %.5f / %.5f / %.5f "
                 "(low / median / high): backlight %d of 255 (%d%%)", light, (unsigned long)s_luma, lines, gain,
                 lo, med, hi, app_backlight_level(), app_backlight_percent());
    }
}

/* --- V4L2 helpers ------------------------------------------------------ */

static esp_err_t set_fmt(int fd, uint32_t type, uint32_t pixfmt, uint32_t w, uint32_t h)
{
    struct v4l2_format f = { .type = type };
    f.fmt.pix.width = w;
    f.fmt.pix.height = h;
    f.fmt.pix.pixelformat = pixfmt;
    return ioctl(fd, VIDIOC_S_FMT, &f) == 0 ? ESP_OK : ESP_FAIL;
}

static void set_ctrl(int fd, uint32_t id, int32_t value)
{
    struct v4l2_ext_control c = { .id = id, .value = value };
    struct v4l2_ext_controls cs = { .ctrl_class = V4L2_CID_CODEC_CLASS, .count = 1, .controls = &c };
    if (ioctl(fd, VIDIOC_S_EXT_CTRLS, &cs) != 0) ESP_LOGW(TAG, "control 0x%lx not set", (unsigned long)id);
}

static int32_t get_ctrl(int fd, uint32_t id)
{
    struct v4l2_ext_control c = { .id = id };
    struct v4l2_ext_controls cs = { .ctrl_class = V4L2_CID_CODEC_CLASS, .count = 1, .controls = &c };
    return ioctl(fd, VIDIOC_G_EXT_CTRLS, &cs) == 0 ? c.value : -1;
}

static esp_err_t req_mmap(int fd, uint32_t type, int count, uint8_t **bufs)
{
    struct v4l2_requestbuffers req = { .count = count, .type = type, .memory = V4L2_MEMORY_MMAP };
    if (ioctl(fd, VIDIOC_REQBUFS, &req) != 0) return ESP_FAIL;
    for (int i = 0; i < count; i++) {
        struct v4l2_buffer b = { .type = type, .memory = V4L2_MEMORY_MMAP, .index = i };
        if (ioctl(fd, VIDIOC_QUERYBUF, &b) != 0) return ESP_FAIL;
        bufs[i] = mmap(NULL, b.length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, b.m.offset);
        if (bufs[i] == MAP_FAILED) return ESP_ERR_NO_MEM;
        if (ioctl(fd, VIDIOC_QBUF, &b) != 0) return ESP_FAIL;
    }
    return ESP_OK;
}

static esp_err_t stream_on(int fd, uint32_t type)
{
    int t = type;
    return ioctl(fd, VIDIOC_STREAMON, &t) == 0 ? ESP_OK : ESP_FAIL;
}

/* An IDR slice among the NAL units of an Annex B access unit? */
static bool is_key(const uint8_t *d, size_t n)
{
    for (size_t i = 0; i + 3 < n; i++) {
        if (d[i] == 0 && d[i + 1] == 0 && d[i + 2] == 1) {
            uint8_t type = d[i + 3] & 0x1F;
            if (type == 5) return true;
            if (type == 1) return false;              /* a non-IDR slice */
            i += 2;
        }
    }
    return false;
}

/* --- capture and encode ------------------------------------------------ */

/* One camera frame through the encoder; the result goes to the queue. */
static void encode(const uint8_t *yuv, size_t len, int64_t now)
{
    struct v4l2_buffer in = {
        .type = V4L2_BUF_TYPE_VIDEO_OUTPUT, .memory = V4L2_MEMORY_USERPTR, .index = 0,
        .m.userptr = (unsigned long)yuv, .length = len, .bytesused = len,
    };
    if (ioctl(s_enc, VIDIOC_QBUF, &in) != 0) return;
    struct v4l2_buffer out = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP };
    if (ioctl(s_enc, VIDIOC_DQBUF, &out) != 0) return;
    struct v4l2_buffer done = { .type = V4L2_BUF_TYPE_VIDEO_OUTPUT, .memory = V4L2_MEMORY_USERPTR };
    ioctl(s_enc, VIDIOC_DQBUF, &done);

    if (out.bytesused > 0) {
        video_frame_t f = {
            .len = out.bytesused,
            .key = is_key(s_enc_buf, out.bytesused),
            .ts48 = (uint64_t)now * 48 / 1000,
        };
        f.data = heap_caps_malloc(f.len, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (f.data) {
            memcpy(f.data, s_enc_buf, f.len);
            s_stats.encoded++;
            s_stats.keys += f.key;
            s_stats.bytes += f.len;
            if (xQueueSend(s_q, &f, 0) != pdTRUE) {
                s_stats.dropped++;
                free(f.data);
            }
        }
    }
    out.flags = 0;
    ioctl(s_enc, VIDIOC_QBUF, &out);
}

static void capture_task(void *arg)
{
    while (1) {
        struct v4l2_buffer b = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP };
        if (ioctl(s_cam, VIDIOC_DQBUF, &b) != 0) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        s_stats.captured++;
        if (s_stats.captured % 15 == 0 && b.bytesused) sample_luma(s_cam_buf[b.index], b.bytesused);
        if (s_rate_want != s_rate) {
            /* The encoder takes a new bit rate while it runs; only this
             * task touches it. */
            s_rate = s_rate_want;
            set_ctrl(s_enc, V4L2_CID_MPEG_VIDEO_BITRATE, (int32_t)s_rate);
        }
        if (s_active && b.bytesused) {
            int64_t t0 = esp_timer_get_time();
            encode(s_cam_buf[b.index], b.bytesused, t0);
            s_t_enc += esp_timer_get_time() - t0;
            s_t_n++;
        }
        ioctl(s_cam, VIDIOC_QBUF, &b);
    }
}

/* CPU share per task over the last interval (debug). */
static void log_cpu(void)
{
    static TaskStatus_t prev[40], cur[40];
    static UBaseType_t nprev;
    static configRUN_TIME_COUNTER_TYPE prev_total;
    configRUN_TIME_COUNTER_TYPE total;
    UBaseType_t n = uxTaskGetSystemState(cur, 40, &total);
    configRUN_TIME_COUNTER_TYPE dt = total - prev_total;
    if (nprev && dt) {
        char line[200];
        int o = 0;
        for (UBaseType_t i = 0; i < n; i++) {
            for (UBaseType_t j = 0; j < nprev; j++) {
                if (prev[j].xHandle != cur[i].xHandle) continue;
                uint32_t pct = (uint32_t)((cur[i].ulRunTimeCounter - prev[j].ulRunTimeCounter) * 100 / dt);
                if (pct >= 3 && o < (int)sizeof(line) - 24) {
                    o += snprintf(line + o, sizeof(line) - o, "%s %lu%% ", cur[i].pcTaskName, (unsigned long)pct);
                }
            }
        }
        ESP_LOGI(TAG, "cpu (of one core): %s", line);
    }
    memcpy(prev, cur, sizeof(TaskStatus_t) * n);
    nprev = n;
    prev_total = total;
}

static void stats_task(void *arg)
{
    video_stats_t last = { 0 };
    int tick = 0, light_tick = 0;
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        video_stats_t s = s_stats;
        debug_overlay_printf(STATUS_LINE, "VIDEO %s %ux%u | %lu fps %lu/%lu kbit/s | keys %lu drop %lu",
                             s_active ? "on" : "off", WIDTH, HEIGHT,
                             (unsigned long)(s.encoded - last.encoded),
                             (unsigned long)((s.bytes - last.bytes) * 8 / 1000), (unsigned long)(s_rate / 1000),
                             (unsigned long)s.keys, (unsigned long)s.dropped);
        if (s_active && ++tick % 5 == 0) log_cpu();
        measure_light(++light_tick);
        if (s_active) {
            ESP_LOGI(TAG, "%lu frames of %lu captured, enc %lu ms, %lu kbit/s (target %lu), %lu keys, %lu dropped",
                     (unsigned long)(s.encoded - last.encoded), (unsigned long)(s.captured - last.captured),
                     (unsigned long)(s_t_n ? s_t_enc / s_t_n / 1000 : 0), (unsigned long)((s.bytes - last.bytes) * 8 / 1000),
                     (unsigned long)(s_rate / 1000),
                     (unsigned long)(s.keys - last.keys), (unsigned long)(s.dropped - last.dropped));
        }
        last = s;
        s_t_enc = s_t_n = 0;
    }
}

/* --- public ------------------------------------------------------------ */

esp_err_t app_camera_init(void)
{
    if (!app_hw_camera()) {
        ESP_LOGI(TAG, "no camera: voice only");
        return ESP_OK;
    }
    s_q = xQueueCreate(QUEUE_FRAMES, sizeof(video_frame_t));
    if (!s_q) return ESP_ERR_NO_MEM;
    esp_err_t err = app_video_main(bsp_i2c_get_handle());   /* esp_video: CSI, ISP, H.264 */
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_video init failed: %s", esp_err_to_name(err));
        return err;
    }

    s_cam = open(ESP_VIDEO_MIPI_CSI_DEVICE_NAME, O_RDONLY);
    if (s_cam < 0 || set_fmt(s_cam, V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_PIX_FMT_YUV420, WIDTH, HEIGHT) != ESP_OK ||
        req_mmap(s_cam, V4L2_BUF_TYPE_VIDEO_CAPTURE, CAM_BUFFERS, s_cam_buf) != ESP_OK) {
        ESP_LOGE(TAG, "camera setup failed");
        return ESP_FAIL;
    }

    s_enc = open(ESP_VIDEO_H264_DEVICE_NAME, O_RDWR);
    if (s_enc < 0) {
        ESP_LOGE(TAG, "no H.264 encoder device");
        return ESP_FAIL;
    }
    set_ctrl(s_enc, V4L2_CID_MPEG_VIDEO_H264_I_PERIOD, I_PERIOD);
    set_ctrl(s_enc, V4L2_CID_MPEG_VIDEO_BITRATE, BITRATE);
    set_ctrl(s_enc, V4L2_CID_MPEG_VIDEO_H264_MIN_QP, MIN_QP);
    set_ctrl(s_enc, V4L2_CID_MPEG_VIDEO_H264_MAX_QP, MAX_QP);
    /* Rate control spreads the bit rate over this frame rate. */
    struct v4l2_streamparm parm = { .type = V4L2_BUF_TYPE_VIDEO_OUTPUT };
    parm.parm.output.timeperframe.numerator = 1;
    parm.parm.output.timeperframe.denominator = FPS;
    if (ioctl(s_enc, VIDIOC_S_PARM, &parm) != 0) ESP_LOGW(TAG, "encoder frame rate not set");
    ESP_LOGI(TAG, "encoder: I period %ld, bit rate %ld, QP %ld..%ld",
             (long)get_ctrl(s_enc, V4L2_CID_MPEG_VIDEO_H264_I_PERIOD), (long)get_ctrl(s_enc, V4L2_CID_MPEG_VIDEO_BITRATE),
             (long)get_ctrl(s_enc, V4L2_CID_MPEG_VIDEO_H264_MIN_QP), (long)get_ctrl(s_enc, V4L2_CID_MPEG_VIDEO_H264_MAX_QP));
    struct v4l2_requestbuffers in_req = {
        .count = 1, .type = V4L2_BUF_TYPE_VIDEO_OUTPUT, .memory = V4L2_MEMORY_USERPTR,
    };
    if (set_fmt(s_enc, V4L2_BUF_TYPE_VIDEO_OUTPUT, V4L2_PIX_FMT_YUV420, WIDTH, HEIGHT) != ESP_OK ||
        ioctl(s_enc, VIDIOC_REQBUFS, &in_req) != 0 ||
        set_fmt(s_enc, V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_PIX_FMT_H264, WIDTH, HEIGHT) != ESP_OK ||
        req_mmap(s_enc, V4L2_BUF_TYPE_VIDEO_CAPTURE, 1, &s_enc_buf) != ESP_OK ||
        stream_on(s_enc, V4L2_BUF_TYPE_VIDEO_CAPTURE) != ESP_OK ||
        stream_on(s_enc, V4L2_BUF_TYPE_VIDEO_OUTPUT) != ESP_OK) {
        ESP_LOGE(TAG, "H.264 encoder setup failed");
        return ESP_FAIL;
    }
    if (stream_on(s_cam, V4L2_BUF_TYPE_VIDEO_CAPTURE) != ESP_OK) {
        ESP_LOGE(TAG, "camera stream failed");
        return ESP_FAIL;
    }
    /* High priority but almost no CPU: it waits on the ISP and the
     * encoder hardware, and must pick frames up on time; core 1, where the
     * session and the Opus encoder do not compete. */
    xTaskCreatePinnedToCore(capture_task, "camera", 6144, NULL, 7, NULL, 1);
    xTaskCreate(stats_task, "camera_stats", 3072, NULL, 2, NULL);
    ESP_LOGI(TAG, "ready: %ux%u, H.264 %d fps, %d kbit/s, keyframe every %d frames",
             WIDTH, HEIGHT, FPS, BITRATE / 1000, I_PERIOD);
    return ESP_OK;
}

void app_camera_set_active(bool on)
{
    if (!s_q || on == s_active) return;                /* no camera */
    s_active = on;
    if (!on) {
        video_frame_t f;
        while (xQueueReceive(s_q, &f, 0) == pdTRUE) free(f.data);
    }
    ESP_LOGI(TAG, "video %s", on ? "on" : "off");
}

void app_camera_set_bitrate(uint32_t bps)
{
    s_rate_want = bps;
}

bool app_camera_take(video_frame_t *f)
{
    return s_q && xQueueReceive(s_q, f, 0) == pdTRUE;
}

void app_camera_free(video_frame_t *f)
{
    free(f->data);
    f->data = NULL;
}

void app_camera_get_stats(video_stats_t *s)
{
    *s = s_stats;
}
