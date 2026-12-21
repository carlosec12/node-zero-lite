#pragma once

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

// Inicia una actualización OTA en segundo plano desde una URL http(s).
esp_err_t tb_ota_start(const char *url);

// Último error registrado (cadena vacía si no hay).
const char *tb_ota_last_error(void);

#ifdef __cplusplus
}
#endif
