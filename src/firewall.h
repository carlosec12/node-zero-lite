#pragma once

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// Firewall LAN + control real del portal + límite de banda por cliente.
// Todo se aplica en el hook IPv4 de lwIP sin malloc ni copias de paquetes.

// Registra el netif lwIP del SoftAP (obtenido con esp_netif_get_netif_impl).
void tb_fw_set_ap_netif(void *netif_ap);
// Política: exigir portal autorizado, aislar de la LAN y entre clientes, límite kbit/s.
void tb_fw_set_policy(bool require_auth, bool isolate, uint16_t bw_kbps);
void tb_fw_set_bw(uint16_t bw_kbps);
void tb_fw_set_isolate(bool isolate);
void tb_fw_set_require_auth(bool require_auth);

// Contadores acumulados desde el arranque
void tb_fw_counters(uint32_t *dropped_unauth, uint32_t *dropped_lan, uint32_t *dropped_isolate,
                    uint32_t *dropped_bw, uint32_t *total);

#ifdef __cplusplus
}
#endif
