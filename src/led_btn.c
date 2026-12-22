#include "led_btn.h"
#include "wifi_repeater.h"
#include "net_probe.h"
#include "nvs_config.h"
#include "storage.h"
#include "driver/gpio.h"
#include "driver/rmt_tx.h"
#include "driver/rmt_encoder.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include <string.h>

static const char *TAG = "tb_led";

// El LED RGB de las DevKitC-1 está en GPIO48 (v1.0) o GPIO38 (v1.1): se pilotan ambos.
#ifndef TB_LED_GPIO_A
#define TB_LED_GPIO_A 48
#endif
#ifndef TB_LED_GPIO_B
#define TB_LED_GPIO_B 38
#endif
#ifndef TB_BOOT_GPIO
#define TB_BOOT_GPIO 0
#endif

static rmt_channel_handle_t s_ch[2] = {NULL, NULL};
static rmt_encoder_handle_t s_enc = NULL;
static bool s_led_ok = false;
static bool s_btn_ok = false;
static volatile uint32_t s_btn_last_ms = 0;
static uint32_t s_blink_ms = 0;
static volatile int64_t  s_force_until_us = 0;
static volatile uint8_t  s_fr = 0, s_fg = 0, s_fb = 0;
static volatile uint8_t  s_fblink = 0;
static volatile int      s_err_phases = 0; // 6 fases = 3 destellos cian (on/off)

#define LED_HOLD_RECOVER_MS 5000U
#define LED_HOLD_FACTORY_MS 15000U

static rmt_symbol_word_t s_syms[24];

static void ws2812_send(uint8_t r, uint8_t g, uint8_t b) {
    if (!s_led_ok || !s_enc) return;
    uint8_t grb[3] = { g, r, b };
    for (int i = 0; i < 24; i++) {
        int bit = (grb[i / 8] >> (7 - (i % 8))) & 1;
        s_syms[i].level0 = 1;
        s_syms[i].duration0 = bit ? 7 : 3; // 10 MHz -> 0.1 us por tick
        s_syms[i].level1 = 0;
        s_syms[i].duration1 = bit ? 6 : 9;
    }
    rmt_transmit_config_t tx_cfg = { .loop_count = 0 };
    for (int c = 0; c < 2; c++) {
        if (!s_ch[c]) continue;
        if (rmt_transmit(s_ch[c], s_enc, s_syms, sizeof(s_syms), &tx_cfg) == ESP_OK) {
            rmt_tx_wait_all_done(s_ch[c], 50);
        }
    }
}

static void led_channel_init(int slot, int gpio) {
    rmt_tx_channel_config_t cfg = {
        .gpio_num = (gpio_num_t)gpio,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = 10000000,
        .mem_block_symbols = 48,
        .trans_queue_depth = 2,
    };
    if (rmt_new_tx_channel(&cfg, &s_ch[slot]) == ESP_OK && s_ch[slot]) {
        if (rmt_enable(s_ch[slot]) == ESP_OK) {
            s_led_ok = true;
        }
    }
}

static void led_task(void *arg) {
    (void)arg;
    uint32_t press_ms = 0;
    while (1) {
        if (s_err_phases > 0) {
            bool on = (s_err_phases & 1) == 0; // 6->on, 5->off, 4->on, 3->off, 2->on, 1->off
            ws2812_send(0, on ? 180 : 0, on ? 200 : 0);
            s_err_phases--;
            vTaskDelay(pdMS_TO_TICKS(160));
            continue;
        }
        if (s_force_until_us && esp_timer_get_time() < s_force_until_us) {
            if (s_fblink && (((esp_timer_get_time() / 500000) & 1) != 0)) {
                ws2812_send(0, 0, 0); // parpadeo: medio segundo apagado
            } else {
                ws2812_send(s_fr, s_fg, s_fb); // prueba de color forzada desde el panel
            }
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        bool pressed = s_btn_ok && gpio_get_level((gpio_num_t)TB_BOOT_GPIO) == 0;
        if (pressed) {
            press_ms += 100;
            if (press_ms >= LED_HOLD_FACTORY_MS) {
                s_btn_last_ms = press_ms;
                ESP_LOGW(TAG, "BOOT %u ms: restablecimiento de fábrica", (unsigned)press_ms);
                ws2812_send(150, 150, 150);
                vTaskDelay(pdMS_TO_TICKS(120));
                tb_config_factory_reset();
                tb_storage_format();
                esp_restart();
            } else if (press_ms >= LED_HOLD_RECOVER_MS) {
                if (press_ms >= LED_HOLD_FACTORY_MS - 2500U) {
                    ws2812_send(150, 150, 150); // blanco: casi reset de fábrica
                } else {
                    uint32_t ph = (press_ms / 250U) & 1U; // ámbar parpadeante
                    ws2812_send(ph ? 130 : 0, ph ? 40 : 0, 0);
                }
            } else {
                ws2812_send(40, 20, 0);
            }
        } else {
            if (press_ms >= LED_HOLD_RECOVER_MS) {
                s_btn_last_ms = press_ms;
                ESP_LOGW(TAG, "BOOT %u ms: recuperación Wi-Fi", (unsigned)press_ms);
                ws2812_send(130, 0, 0);
                vTaskDelay(pdMS_TO_TICKS(150));
                tb_config_wifi_recover();
                esp_restart();
            }
            press_ms = 0;

            tb_net_status_t st;
            tb_wifi_repeater_get_status(&st);
            uint8_t mode = tb_wifi_get_mode();
            uint8_t inet = (uint8_t)tb_net_get_state(NULL, 0);
            s_blink_ms += 100;
            bool no_net = (mode == TB_MODE_CAPTIVE_ONLY) || !tb_wifi_has_profiles();
            if (no_net) {
                // Blanco parpadeando: no hay ninguna red (sin perfiles guardados o modo solo portal)
                bool on = ((s_blink_ms / 500U) & 1U) == 0;
                ws2812_send(on ? 120 : 0, on ? 120 : 0, on ? 120 : 0);
            } else if (!st.sta_connected) {
                if (st.ap_clients > 0) {
                    bool on = ((s_blink_ms / 500U) & 1U) == 0;
                    ws2812_send(on ? 200 : 0, 0, 0); // rojo intermitente: sin conexión con clientes
                } else {
                    ws2812_send(200, 0, 0);           // rojo fijo: sin conexión y sin clientes
                }
            } else if (inet == TB_INET_ONLINE) {
                if (st.ap_clients > 0) {
                    bool grn = ((s_blink_ms / 1000U) & 1U) == 0;
                    if (grn) ws2812_send(0, 160, 20);
                    else     ws2812_send(150, 150, 150); // alterna verde <-> blanco: Internet OK con clientes
                } else {
                    ws2812_send(0, 160, 20);             // verde fijo: Internet OK sin clientes
                }
            } else {
                bool on = ((s_blink_ms / 500U) & 1U) == 0;
                ws2812_send(on ? 160 : 0, on ? 110 : 0, 0); // amarillo parpadeante: conectado sin Internet
            }
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

esp_err_t tb_led_btn_start(void) {
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << TB_BOOT_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    s_btn_ok = (gpio_config(&io) == ESP_OK);

    rmt_copy_encoder_config_t enc_cfg;
    memset(&enc_cfg, 0, sizeof(enc_cfg));
    if (rmt_new_copy_encoder(&enc_cfg, &s_enc) == ESP_OK && s_enc) {
        led_channel_init(0, TB_LED_GPIO_A);
        led_channel_init(1, TB_LED_GPIO_B);
    }
    if (s_led_ok) ws2812_send(0, 0, 90); // azul de arranque
    ESP_LOGW(TAG, "LED RGB %s | BOOT %s", s_led_ok ? "OK" : "no disponible", s_btn_ok ? "armado" : "no disponible");

    if (xTaskCreate(led_task, "tb_led", 3072, NULL, 1, NULL) != pdPASS) return ESP_FAIL;
    return ESP_OK;
}

bool tb_led_ready(void) { return s_led_ok; }
bool tb_btn_ready(void) { return s_btn_ok; }
uint32_t tb_btn_last_ms(void) { return s_btn_last_ms; }

void tb_led_test(uint8_t r, uint8_t g, uint8_t b, uint32_t ms, bool blink) {
    s_fr = r;
    s_fg = g;
    s_fb = b;
    s_fblink = blink ? 1 : 0;
    s_force_until_us = esp_timer_get_time() + (int64_t)ms * 1000;
}

void tb_led_flash_error(void) {
    s_err_phases = 6; // 3 destellos cian (on/off x 3) y vuelve al estado normal
}
