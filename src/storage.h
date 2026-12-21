#pragma once

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

// Monta la partición "storage" (9,9 MB) en /storage con SPIFFS (lista de proxies,
// leads, estadísticas diarias y logo del portal). Formatea si el montaje falla.
esp_err_t tb_storage_init(void);
void      tb_storage_format(void);
bool      tb_storage_ready(void);

#ifdef __cplusplus
}
#endif
