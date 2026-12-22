#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

// LED RGB WS2812 de estado + botón BOOT (GPIO0).
// - Pulsación 5 s y soltar: recuperación Wi-Fi (borra redes guardadas y MAC clonada).
// - Pulsación 15 s: restablecimiento de fábrica (conserva ap_psk/adm_psk de provisión).
esp_err_t tb_led_btn_start(void);
bool      tb_led_ready(void);
bool      tb_btn_ready(void);
uint32_t  tb_btn_last_ms(void); // última pulsación larga atendida (diagnóstico)
// Fuerza un color del LED durante ms (prueba desde el panel). Pasado el tiempo vuelve al estado normal.
// blink = 1 hace parpadear el color (500 ms encendido / 500 ms apagado).
void      tb_led_test(uint8_t r, uint8_t g, uint8_t b, uint32_t ms, bool blink);
// Hace titilar el LED en cian 3 veces cuando ocurre un error y vuelve a la normalidad.
void      tb_led_flash_error(void);

#ifdef __cplusplus
}
#endif
