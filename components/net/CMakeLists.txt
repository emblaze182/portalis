idf_component_register(SRCS "net_if_eth.c" "net_time.c" "net_udp.c"
                       INCLUDE_DIRS "include"
                       REQUIRES esp_netif lwip esp_event
                       PRIV_REQUIRES esp_eth esp_timer)
