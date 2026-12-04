idf_component_register(SRCS "net_if_eth.c" "net_time.c" "time_rules.c" "net_udp.c"
                       INCLUDE_DIRS "include"
                       REQUIRES esp_netif lwip esp_event
                       PRIV_REQUIRES esp_eth esp_timer nvs_flash)
# The build time: the clock's floor until a time is agreed (net_time.c).
string(TIMESTAMP NET_BUILD_UNIX_S "%s" UTC)
target_compile_definitions(${COMPONENT_LIB} PRIVATE NET_BUILD_UNIX_S=${NET_BUILD_UNIX_S})
