idf_component_register(SRCS "moq_client.c"
                       INCLUDE_DIRS "include"
                       REQUIRES quic
                       PRIV_REQUIRES heap log esp_timer)
