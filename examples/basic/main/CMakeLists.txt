# Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
idf_component_register(SRCS "main.c" "status_led.c" INCLUDE_DIRS "." REQUIRES netbird_lite esp_driver_rmt esp_driver_gpio protocol_examples_common esp_http_server nvs_flash esp_netif esp_event esp_wifi)
