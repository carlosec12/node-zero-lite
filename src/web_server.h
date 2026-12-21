#pragma once

#include "esp_err.h"
#include "nvs_config.h"

#ifdef __cplusplus
extern "C" {
#endif

esp_err_t tb_web_server_start(tb_config_t *cfg);

#ifdef __cplusplus
}
#endif
