idf_component_register(SRCS "dc_sha256.c" "dc_aes.c" "dc_aes_sw.c" "dc_p256.c" "dc_selftest.c"
                       INCLUDE_DIRS "include"
                       REQUIRES mbedtls esp_hal_security
                       PRIV_REQUIRES esp_security esp_timer log freertos)
