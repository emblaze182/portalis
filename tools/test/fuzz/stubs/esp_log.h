/* Fuzz stand-in for ESP-IDF's log: formats are checked, nothing printed. */
#pragma once
#include <stdio.h>
#define FZ_LOG_(tag, fmt, ...) do { if (0) printf(fmt, ##__VA_ARGS__); (void)(tag); } while (0)
#define ESP_LOGE(tag, fmt, ...) FZ_LOG_(tag, fmt, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) FZ_LOG_(tag, fmt, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) FZ_LOG_(tag, fmt, ##__VA_ARGS__)
#define ESP_LOGD(tag, fmt, ...) FZ_LOG_(tag, fmt, ##__VA_ARGS__)
#define ESP_LOGV(tag, fmt, ...) FZ_LOG_(tag, fmt, ##__VA_ARGS__)
