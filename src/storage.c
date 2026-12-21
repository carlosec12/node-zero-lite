#include "storage.h"
#include "esp_spiffs.h"
#include "esp_log.h"

static const char *TAG = "tb_fs";
static bool s_ready = false;

esp_err_t tb_storage_init(void) {
    if (s_ready) return ESP_OK;
    esp_vfs_spiffs_conf_t conf = {
        .base_path = "/storage",
        .partition_label = "storage",
        .max_files = 6,
        .format_if_mount_failed = true,
    };
    esp_err_t err = esp_vfs_spiffs_register(&conf);
    if (err != ESP_OK) {
        // Un intento de formateo explícito antes de rendirse
        (void)esp_spiffs_format("storage");
        err = esp_vfs_spiffs_register(&conf);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "No se pudo montar storage: %s", esp_err_to_name(err));
        return err;
    }
    size_t total = 0, used = 0;
    if (esp_spiffs_info("storage", &total, &used) == ESP_OK) {
        ESP_LOGW(TAG, "storage montado: %u/%u KB usados", (unsigned)(used / 1024), (unsigned)(total / 1024));
    }
    s_ready = true;
    return ESP_OK;
}

void tb_storage_format(void) {
    s_ready = false;
    esp_vfs_spiffs_unregister("storage");
    (void)esp_spiffs_format("storage");
    (void)tb_storage_init();
}

bool tb_storage_ready(void) { return s_ready; }
