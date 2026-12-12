# Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
idf_component_register(SRCS "main.c" INCLUDE_DIRS "." REQUIRES netbird_lite protocol_examples_common esp_app_format esp_http_server nvs_flash esp_netif esp_event esp_wifi)
