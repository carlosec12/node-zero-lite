#include "net_probe.h"
#include "wifi_repeater.h"
#include "events.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>

static const char *TAG = "tb_probe";
static char s_last_redirect[128] = {0};
static tb_inet_state_t s_state = TB_INET_UNKNOWN;
static uint32_t s_last_ms = 0;

uint32_t tb_net_last_ms(void) { return s_last_ms; }

static esp_err_t probe_event_handler(esp_http_client_event_t *evt) {
    if (evt->event_id == HTTP_EVENT_ON_HEADER && evt->header_key && evt->header_value) {
        if (strcasecmp(evt->header_key, "Location") == 0) {
            strncpy(s_last_redirect, evt->header_value, sizeof(s_last_redirect) - 1);
            s_last_redirect[sizeof(s_last_redirect) - 1] = '\0';
        }
    }
    return ESP_OK;
}

static tb_inet_state_t probe_one(const char *url) {
    esp_http_client_config_t cfg = {
        .url = url,
        .method = HTTP_METHOD_GET,
        .timeout_ms = 3500,
        .disable_auto_redirect = true,
        .event_handler = probe_event_handler,
    };
    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    if (!client) return TB_INET_OFFLINE;

    tb_inet_state_t state = TB_INET_OFFLINE;
    if (esp_http_client_perform(client) == ESP_OK) {
        int code = esp_http_client_get_status_code(client);
        if (code == 204) {
            state = TB_INET_ONLINE;
        } else if (code == 301 || code == 302 || code == 303 || code == 307 || code == 200) {
            state = TB_INET_CAPTIVE;
            ESP_LOGW(TAG, "Portal cautivo upstream detectado (HTTP %d): %s", code, s_last_redirect);
        }
    }
    esp_http_client_cleanup(client);
    return state;
}

tb_inet_state_t tb_net_probe_check(char *redirect_url, int redirect_len) {
    s_last_redirect[0] = '\0';
    int64_t t0 = esp_timer_get_time();

    tb_inet_state_t state = probe_one("http://connectivitycheck.gstatic.com/generate_204");
    if (state == TB_INET_OFFLINE) {
        // Respaldo por si el DNS/firewall bloquea gstatic
        state = probe_one("http://clients3.google.com/generate_204");
    }
    s_last_ms = (state == TB_INET_ONLINE) ? (uint32_t)((esp_timer_get_time() - t0) / 1000ULL) : 0;
    s_state = state;

    if (redirect_url && redirect_len > 0) {
        strncpy(redirect_url, s_last_redirect, (size_t)redirect_len - 1);
        redirect_url[redirect_len - 1] = '\0';
    }
    return state;
}

tb_inet_state_t tb_net_get_state(char *redirect_url, int redirect_len) {
    if (redirect_url && redirect_len > 0) {
        strncpy(redirect_url, s_last_redirect, (size_t)redirect_len - 1);
        redirect_url[redirect_len - 1] = '\0';
    }
    return s_state;
}

static void probe_task(void *arg) {
    (void)arg;
    // Esperar a que STA conecte (máx. 15 s) para encender el LED verde rápido al arrancar
    for (int w = 0; w < 15; w++) {
        tb_net_status_t wst;
        tb_wifi_repeater_get_status(&wst);
        if (wst.sta_connected) break;
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    vTaskDelay(pdMS_TO_TICKS(1500));
    int offline_streak = 0;
    while (1) {
        tb_net_status_t wst;
        tb_wifi_repeater_get_status(&wst);
        if (wst.sta_connected) {
            tb_inet_state_t prev = s_state;
            tb_inet_state_t cur = tb_net_probe_check(NULL, 0);
            if (cur == TB_INET_OFFLINE) {
                offline_streak++;
                if (offline_streak >= 2) {
                    // 2 sondas seguidas sin Internet (~2 min): probar otra red guardada
                    if (tb_wifi_failover_next()) {
                        offline_streak = 0;
                    }
                }
            } else {
                offline_streak = 0;
                if (prev == TB_INET_OFFLINE && cur == TB_INET_ONLINE) {
                    tb_event_push(TB_EV_INET_UP, "Internet restablecido", wst.connected_ssid);
                }
            }
        } else {
            offline_streak = 0;
            s_state = TB_INET_OFFLINE;
            s_last_ms = 0;
        }
        vTaskDelay(pdMS_TO_TICKS(60000));
    }
}

esp_err_t tb_net_probe_start(void) {
    static bool started = false;
    if (started) return ESP_OK;
    started = true;
    return (xTaskCreate(probe_task, "tb_probe", 8192, NULL, 2, NULL) == pdPASS) ? ESP_OK : ESP_FAIL;
}
