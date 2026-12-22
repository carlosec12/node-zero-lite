#pragma once

#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

esp_err_t tb_captive_dns_start(void);
void      tb_captive_dns_stop(void);
void      tb_captive_set_upstream_dns(const char *dns_ip);
void      tb_portal_mark_ip_authed(uint32_t ip_addr);
void      tb_portal_unmark_ip_authed(uint32_t ip_addr);
bool      tb_portal_is_ip_authed(uint32_t ip_addr);
void      tb_portal_clear_all_auth(void);
uint32_t  tb_portal_auth_count(void); // ingresos al portal desde el arranque

// Filtro de publicidad/rastreo por DNS (clientes autenticados)
void      tb_captive_set_adblock(bool on);
void      tb_captive_set_social_mask(uint8_t mask);
uint8_t   tb_captive_get_social_mask(void);
void      tb_captive_set_no_video(bool on);
bool      tb_captive_get_no_video(void);
uint32_t  tb_captive_blocked_count(void);

#ifdef __cplusplus
}
#endif
