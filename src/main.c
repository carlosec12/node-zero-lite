#include "nvs_config.h"
#include "wifi_repeater.h"
#include "captive_dns.h"
#include "web_server.h"
#include "cf_client.h"
#include "hid_tinyusb.h"
#include "net_probe.h"
#include "firewall.h"
#include "storage.h"
#include "led_btn.h"
#include "stats.h"
#include "proxy.h"
#include "agent.h"
#include "ota_update.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_sntp.h"
#include "esp_heap_caps.h"
#include "version.h"

#ifndef TB_ENABLE_HID
#define TB_ENABLE_HID 1
#endif

static const char *TAG = "tb_main";
static tb_config_t s_cfg;
static tb_features_t s_feat;

void app_main(void) {
    ESP_ERROR_CHECK(tb_nvs_init());
    tb_config_load(&s_cfg);

    ESP_LOGW(TAG, "Iniciando Node-Zero Lite | Modo=%u | Captive=%u",
             s_cfg.mode, s_cfg.captive_enabled);

    // 0. Almacenamiento persistente (/storage en SPIFFS): proxies, leads, stats y logo
    if (tb_storage_init() != ESP_OK) {
        ESP_LOGW(TAG, "sin /storage: los proxies, leads, estadísticas y logo no persistirán");
    }
    tb_stats_start();

    // 1. Iniciar Wi-Fi AP/STA + NAPT según el perfil
    ESP_ERROR_CHECK(tb_wifi_repeater_start(&s_cfg));

    // Firewall lwIP: registrar la interfaz del SoftAP y aplicar la política configurada
    tb_fw_set_ap_netif(tb_wifi_ap_impl());
    tb_features_load(&s_feat);
    {
        bool portal = (s_cfg.captive_enabled && s_cfg.mode != TB_MODE_PURE_REPEATER);
        // En modo solo repetidor (extensor de LAN) no se aísla la red local
        bool iso = (s_feat.isolate != 0) && (s_cfg.mode != TB_MODE_PURE_REPEATER);
        tb_fw_set_policy(portal, iso, s_feat.bw_kbps);
        tb_proxy_set_mode(s_feat.proxy_mode, s_feat.proxy_sel);
        tb_stats_set_tz(s_feat.tz);
        tb_wifi_set_open_auto(s_feat.open_auto != 0);
    }
    ESP_LOGW(TAG, "Firewall: portal=%u aislamiento=%u banda=%u kbps",
             (unsigned)(s_cfg.captive_enabled && s_cfg.mode != TB_MODE_PURE_REPEATER),
             (unsigned)((s_feat.isolate != 0) && (s_cfg.mode != TB_MODE_PURE_REPEATER)),
             (unsigned)s_feat.bw_kbps);

    // Wi-Fi arrancado: la imagen actual es válida (cancela un rollback de OTA pendiente)
    esp_ota_mark_app_valid_cancel_rollback();
    // Sonda periódica: detecta portales cautivos de la red superior sin bloquear el portal propio
    tb_net_probe_start();
    // OTA automática desde el repositorio público (manifiesto firmware/latest.txt)
    tb_ota_auto_start();
    ESP_LOGW(TAG, "Partición: %s | Firmware: %s",
             esp_ota_get_running_partition()->label, TB_FW_VERSION);

    // 2. Iniciar DNS raw UDP para Portal Cautivo (solo si está activo y no es modo 3 puro)
    if (s_cfg.captive_enabled && s_cfg.mode != TB_MODE_PURE_REPEATER) {
        tb_captive_dns_start();
    }

    // 2b. Proxies gratuitos: lista persistente + proxy HTTP local para clientes del AP
    tb_proxy_init();
    if (s_feat.proxy_port) tb_proxy_server_start(s_feat.proxy_port);
    // 2c. Agente de bolsillo (LLM remoto compatible con OpenAI; apagado por defecto)
    tb_agent_start();

    // 3. Iniciar servidor HTTP nativo ligero (local)
    ESP_ERROR_CHECK(tb_web_server_start(&s_cfg));

    // 3b. LED RGB de estado + botón BOOT (5 s recuperación Wi-Fi, 15 s reset de fábrica)
    tb_led_btn_start();

    // 4. Iniciar cliente Cloudflare Worker (node-zero) si está configurado
    tb_cf_client_start(&s_cfg);

    // 5. TinyUSB HID solo en builds que lo incluyen y si el perfil lo requiere
#if TB_ENABLE_HID
    if (s_cfg.mode == TB_MODE_REPEATER_HID) {
        tb_hid_tinyusb_start();
    }
#else
    if (s_cfg.mode == TB_MODE_REPEATER_HID) {
        ESP_LOGW(TAG, "Modo 1 sin TinyUSB HID en esta edición (build -DTB_ENABLE_HID=0)");
    }
#endif

    // 6. Hora real por SNTP (para el horario comercial de apertura/cierre). Si no hay
    //    internet, se ignora el horario hasta que el reloj se sincronice.
    esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "pool.ntp.org");
    esp_sntp_setservername(1, "time.google.com");
    esp_sntp_init();

    ESP_LOGW(TAG, "Heap libre: %u B | bloque mayor: %u B | heap minimo historico: %u B",
             (unsigned)esp_get_free_heap_size(),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),
             (unsigned)esp_get_minimum_free_heap_size());
}
