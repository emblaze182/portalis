idf_component_register(SRCS "tls13_client.c" "x509.c"
                       INCLUDE_DIRS "include"
                       PRIV_REQUIRES dcrypto esp_hw_support heap)
