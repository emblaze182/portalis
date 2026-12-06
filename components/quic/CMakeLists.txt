idf_component_register(SRCS "qc_conn.c" "qc_driver.c" "qc_probe.c"
                       INCLUDE_DIRS "include"
                       REQUIRES tls13 net lwip
                       PRIV_REQUIRES dcrypto esp_hw_support esp_timer heap log)
