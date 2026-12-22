#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "nvs_config.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool     sta_connected;
    bool     napt_active;
    uint8_t  ap_clients;
    uint8_t  channel;
    char     sta_ip[16];
    char     ap_ip[16];
    char     connected_ssid[TB_SSID_MAX + 1];
} tb_net_status_t;

esp_err_t tb_wifi_repeater_start(const tb_config_t *cfg);
esp_err_t tb_wifi_repeater_connect(const char *ssid, const char *pass);
void      tb_wifi_repeater_get_status(tb_net_status_t *out);
void *    tb_wifi_ap_impl(void);   // struct netif* del SoftAP (para el firewall lwIP)
bool      tb_wifi_gateway_mac(char out[18]); // MAC del router superior si se conoce (ARP)
uint8_t   tb_wifi_get_mode(void);  // tb_mode_t activo
bool      tb_wifi_has_profiles(void); // true si hay alguna red guardada con SSID
void      tb_wifi_set_session_min(uint16_t minutes);
void      tb_wifi_disconnect_sta(void);
bool      tb_wifi_failover_next(void); // Rota al siguiente perfil guardado con auto_join (sin Internet) // corta la conexión superior (no se reconecta sola hasta pedirlo)
void      tb_wifi_set_open_auto(bool on); // conectar solo a la red abierta más fuerte si no hay enlace
bool      tb_wifi_kick_mac(const char *mac_str);
int       tb_wifi_kick_all(void);
int       tb_wifi_scan_json(char *out, size_t out_len);
int       tb_wifi_clients_json(char *out, size_t out_len);
int       tb_wifi_get_ip_rem_s(uint32_t ip_addr);
void      tb_wifi_start_ip_session(uint32_t ip_addr);
void      tb_wifi_start_ip_session_min(uint32_t ip_addr, uint16_t minutes);
void      tb_wifi_stop_ip_session(uint32_t ip_addr);

#ifdef __cplusplus
}
#endif
