#pragma once

#include "esp_err.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Solo se invoca cuando el perfil activo es TB_MODE_REPEATER_HID.
// Con `espressif/esp_tinyusb` agregado en idf_component.yml se habilita
// el driver HID mínimo de teclado (~25-45 KB flash, ~4-8 KB RAM).
esp_err_t tb_hid_tinyusb_start(void);
esp_err_t tb_hid_send_key(uint8_t modifier, uint8_t keycode);

#ifdef __cplusplus
}
#endif
