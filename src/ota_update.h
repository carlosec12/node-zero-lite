#pragma once

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

// Inicia una actualización OTA en segundo plano desde una URL http(s).
esp_err_t tb_ota_start(const char *url);

// Comprobación automática contra el manifiesto del repositorio público de GitHub
// (firmware/latest.txt): si la versión remota es mayor, lanza la OTA y reinicia.
void tb_ota_auto_start(void);
// Dispara una comprobación manual inmediata contra GitHub (no bloqueante).
esp_err_t tb_ota_check_now(void);
// Indica si hay una OTA en progreso.
bool tb_ota_is_running(void);
// Último resultado de la comprobación (texto corto para el log/panel).
const char *tb_ota_check_msg(void);

// Último error registrado (cadena vacía si no hay).
const char *tb_ota_last_error(void);

#ifdef __cplusplus
}
#endif
