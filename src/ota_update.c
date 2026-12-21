#include "ota_update.h"
#include "esp_https_ota.h"
#include "esp_ota_ops.h"
#include "esp_crt_bundle.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>
#include <stdio.h>

static const char *TAG = "tb_ota";
static char s_url[160];
static char s_err[96] = "";
static volatile bool s_running = false;

static void ota_task(void *arg) {
    (void)arg;
    ESP_LOGW(TAG, "OTA desde: %s", s_url);

    esp_http_client_config_t http_cfg = {
        .url = s_url,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 20000,
        .keep_alive_enable = true,
    };
    esp_https_ota_config_t ota_cfg = { .http_config = &http_cfg };

    esp_err_t err = esp_https_ota(&ota_cfg);
    if (err == ESP_OK) {
        ESP_LOGW(TAG, "OTA completada. Reiniciando en la nueva partición...");
        vTaskDelay(pdMS_TO_TICKS(300));
        esp_restart();
    }
    snprintf(s_err, sizeof(s_err), "OTA falló: %s", esp_err_to_name(err));
    ESP_LOGE(TAG, "%s", s_err);
    s_running = false;
    vTaskDelete(NULL);
}

esp_err_t tb_ota_start(const char *url) {
    if (!url || !url[0]) return ESP_ERR_INVALID_ARG;
    if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_running) return ESP_ERR_INVALID_STATE;

    snprintf(s_url, sizeof(s_url), "%s", url);
    s_err[0] = '\0';
    s_running = true;
    // 16 KB: TLS + escritura de flash
    BaseType_t ok = xTaskCreate(ota_task, "tb_ota", 16384, NULL, 3, NULL);
    if (ok != pdPASS) {
        s_running = false;
        return ESP_FAIL;
    }
    return ESP_OK;
}

const char *tb_ota_last_error(void) {
    return s_err;
}
