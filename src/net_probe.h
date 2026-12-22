#pragma once

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    TB_INET_UNKNOWN = 0,
    TB_INET_ONLINE  = 1, // Salida real a internet (HTTP 204)
    TB_INET_CAPTIVE = 2, // Portal cautivo upstream detectado (302/200)
    TB_INET_OFFLINE = 3, // Sin salida / timeout
} tb_inet_state_t;

// Realiza una sonda ligera a http://connectivitycheck.gstatic.com/generate_204.
// Si detecta un portal cautivo upstream, guarda su URL. El portal local sigue activo.
tb_inet_state_t tb_net_probe_check(char *redirect_url, int redirect_len);

// Último resultado conocido, sin lanzar una sonda nueva.
tb_inet_state_t tb_net_get_state(char *redirect_url, int redirect_len);

// Latencia de la última sonda exitosa (ms, 0 si falló).
uint32_t tb_net_last_ms(void);

// Sondeo periódico en segundo plano (cada ~60 s) con failover automático si no hay Internet.
esp_err_t tb_net_probe_start(void);

#ifdef __cplusplus
}
#endif
