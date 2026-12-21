#pragma once

#include "esp_err.h"
#include "nvs_config.h"

#ifdef __cplusplus
extern "C" {
#endif

// Inicia la tarea de sincronización HTTPS saliente hacia el Worker Cloudflare (node-zero).
// Si cfg->cf_url está vacío, no hace nada (0 consumo de RAM/CPU).
esp_err_t tb_cf_client_start(tb_config_t *cfg);

#ifdef __cplusplus
}
#endif
