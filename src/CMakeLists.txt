idf_component_register(
    SRCS
        "main.c"
        "nvs_config.c"
        "wifi_repeater.c"
        "captive_dns.c"
        "web_server.c"
        "cf_client.c"
        "net_probe.c"
        "form_utils.c"
        "hid_tinyusb.c"
        "ota_update.c"
        "firewall.c"
        "storage.c"
        "led_btn.c"
        "stats.c"
        "proxy.c"
        "pago.c"
        "events.c"
        "catalog.c"
    INCLUDE_DIRS "."
    REQUIRES
        nvs_flash
        esp_wifi
        esp_netif
        esp_event
        esp_http_server
        esp_http_client
        esp_https_ota
        app_update
        mbedtls
        espressif__mdns
        lwip
        spiffs
        esp_driver_rmt
        esp_driver_gpio
        esp_timer
)

# Firewall IPv4 dentro de lwIP (hook LWIP_HOOK_IP4_INPUT) sin parchear el framework:
# se define el archivo de hooks extra y su ruta de inclusión para la librería lwip.
idf_component_get_property(tb_lwip_lib lwip COMPONENT_LIB)
if(tb_lwip_lib)
    target_compile_definitions(${tb_lwip_lib} PRIVATE ESP_IDF_LWIP_HOOK_FILENAME="tb_lwip_hooks.h")
    target_include_directories(${tb_lwip_lib} PRIVATE "${CMAKE_CURRENT_LIST_DIR}")
endif()
