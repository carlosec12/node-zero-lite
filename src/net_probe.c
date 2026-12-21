#include "net_probe.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>

static const char *TAG = "tb_probe";
static char s_last_redirect[128] = {0};
static tb_inet_state_t s_state = TB_INET_UNKNOWN;

static esp_err_t probe_event_handler(esp_http_client_event_t *evt) {
    if (evt->event_id == HTTP_EVENT_ON_HEADER && evt->header_key && evt->header_value) {
        if (strcasecmp(evt->header_key, "Location") == 0) {
            strncpy(s_last_redirect, evt->header_value, sizeof(s_last_redirect) - 1);
            s_last_redirect[sizeof(s_last_redirect) - 1] = '\0';
        }
    }
    return ESP_OK;
}

tb_inet_state_t tb_net_probe_check(char *redirect_url, int redirect_len) {
    s_last_redirect[0] = '\0';

    esp_http_client_config_t cfg = {
        .url = "http://connectivitycheck.gstatic.com/generate_204",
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
            // No se toca el DNS cautivo local: el portal propio debe seguir funcionando.
            // El cliente autenticado localmente saldrá al portal externo por NAT.
            ESP_LOGW(TAG, "Portal cautivo upstream detectado (HTTP %d): %s", code, s_last_redirect);
        }
    }
    esp_http_client_cleanup(client);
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
    vTaskDelay(pdMS_TO_TICKS(45000)); // dar tiempo al arranque del Wi-Fi
    while (1) {
        tb_net_probe_check(NULL, 0);
        vTaskDelay(pdMS_TO_TICKS(90000));
    }
}

esp_err_t tb_net_probe_start(void) {
    static bool started = false;
    if (started) return ESP_OK;
    started = true;
    return (xTaskCreate(probe_task, "tb_probe", 8192, NULL, 2, NULL) == pdPASS) ? ESP_OK : ESP_FAIL;
}
