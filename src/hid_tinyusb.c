#include "hid_tinyusb.h"
#include "esp_log.h"

static const char *TAG = "tb_hid";

#ifdef CONFIG_TINYUSB_HID_COUNT
#include "tinyusb.h"
#include "class/hid/hid_device.h"

static const uint8_t s_hid_report_desc[] = {
    TUD_HID_REPORT_DESC_KEYBOARD()
};

esp_err_t tb_hid_tinyusb_start(void) {
    const tinyusb_config_t tusb_cfg = {
        .device_descriptor = NULL,
        .string_descriptor = NULL,
        .external_phy = false,
    };
    esp_err_t err = tinyusb_driver_install(&tusb_cfg);
    if (err == ESP_OK) {
        ESP_LOGW(TAG, "TinyUSB HID activo");
    }
    return err;
}

esp_err_t tb_hid_send_key(uint8_t modifier, uint8_t keycode) {
    if (!tud_hid_ready()) return ESP_ERR_INVALID_STATE;
    uint8_t keys[6] = { keycode, 0, 0, 0, 0, 0 };
    tud_hid_keyboard_report(0, modifier, keys);
    vTaskDelay(pdMS_TO_TICKS(15));
    tud_hid_keyboard_report(0, 0, NULL);
    return ESP_OK;
}
#else
esp_err_t tb_hid_tinyusb_start(void) {
    ESP_LOGW(TAG, "TinyUSB no habilitado en sdkconfig (modo ligero). Agrega espressif/esp_tinyusb para activarlo.");
    return ESP_OK;
}

esp_err_t tb_hid_send_key(uint8_t modifier, uint8_t keycode) {
    (void)modifier;
    (void)keycode;
    return ESP_ERR_NOT_SUPPORTED;
}
#endif
