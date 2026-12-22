#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Tipos de eventos en tiempo real para el centro de notificaciones del APK
#define TB_EV_CLIENT_JOIN   1 // Dispositivo asociado al SoftAP
#define TB_EV_PORTAL_LOGIN  2 // Acceso al portal cautivo (clave o libre)
#define TB_EV_VOUCHER_USE   3 // Voucher canjeado
#define TB_EV_PAGO_CLAIM    4 // Cliente reportó un pago PagoMóvil
#define TB_EV_LEAD_NEW      5 // Nuevo contacto/lead captado
#define TB_EV_INET_DOWN     6 // Pérdida de salida a Internet
#define TB_EV_INET_UP       7 // Internet restablecido
#define TB_EV_CHANNEL_CHG   8 // Cambio automático de canal Wi-Fi
#define TB_EV_CLIENT_KICK   9 // Cliente expulsado desde el panel

// Registra un evento en el buffer circular estático (thread-safe, sin heap)
uint32_t tb_event_push(uint8_t type, const char *title, const char *detail);

// Secuencia monotónica del último evento (0 si no hay ninguno aún)
uint32_t tb_event_seq(void);

// Serializa eventos con seq > since_seq en JSON: {"seq":N,"events":[...]}
int tb_events_since_json(uint32_t since_seq, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
