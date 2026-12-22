#include "ota_update.h"
#include "version.h"
#include "esp_https_ota.h"
#include "esp_ota_ops.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>
#include <stdio.h>

static const char *TAG = "tb_ota";
static char s_url[160];
static char s_err[96] = "";
static volatile bool s_running = false;

static void ota_task(void *arg) {
    (void)arg;
    ESP_LOGW(TAG, "OTA desde: %s", s_url);

    esp_http_client_config_t http_cfg = {
        .url = s_url,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 20000,
        .keep_alive_enable = true,
        // GitHub redirige a una URL firmada larga: el buffer por defecto no la admite
        .buffer_size = 2048,
        .buffer_size_tx = 2048,
    };
    esp_https_ota_config_t ota_cfg = { .http_config = &http_cfg };

    esp_err_t err = esp_https_ota(&ota_cfg);
    if (err == ESP_OK) {
        ESP_LOGW(TAG, "OTA completada. Reiniciando en la nueva partición...");
        vTaskDelay(pdMS_TO_TICKS(300));
        esp_restart();
    }
    snprintf(s_err, sizeof(s_err), "OTA falló: %s", esp_err_to_name(err));
    ESP_LOGE(TAG, "%s", s_err);
    s_running = false;
    vTaskDelete(NULL);
}

esp_err_t tb_ota_start(const char *url) {
    if (!url || !url[0]) return ESP_ERR_INVALID_ARG;
    if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_running) return ESP_ERR_INVALID_STATE;

    snprintf(s_url, sizeof(s_url), "%s", url);
    s_err[0] = '\0';
    s_running = true;
    // 16 KB: TLS + escritura de flash
    BaseType_t ok = xTaskCreate(ota_task, "tb_ota", 12288, NULL, 3, NULL);
    if (ok != pdPASS) {
        s_running = false;
        return ESP_FAIL;
    }
    return ESP_OK;
}

const char *tb_ota_last_error(void) {
    return s_err;
}

// ---------------- OTA automática desde el repositorio público de GitHub ----------------
#define TB_OTA_MANIFEST_URL "https://raw.githubusercontent.com/carlosec12/node-zero-lite/master/firmware/latest.txt"

static char s_chk_msg[128] = "Aún sin comprobar";

const char *tb_ota_check_msg(void) { return s_chk_msg; }
bool tb_ota_is_running(void) { return s_running; }

typedef struct {
    char *buf;
    int len;
    int cap;
} man_ctx_t;

static esp_err_t man_evt(esp_http_client_event_t *e) {
    if (e->event_id == HTTP_EVENT_ON_DATA && e->data && e->data_len > 0 && e->user_data) {
        man_ctx_t *c = (man_ctx_t *)e->user_data;
        int n = e->data_len;
        if (c->len + n >= c->cap) n = c->cap - 1 - c->len;
        if (n > 0) {
            memcpy(c->buf + c->len, e->data, (size_t)n);
            c->len += n;
            c->buf[c->len] = '\0';
        }
    }
    return ESP_OK;
}

static int ver_cmp(const char *a, const char *b) {
    int x[3] = {0, 0, 0}, y[3] = {0, 0, 0};
    sscanf(a, "%d.%d.%d", &x[0], &x[1], &x[2]);
    sscanf(b, "%d.%d.%d", &y[0], &y[1], &y[2]);
    for (int i = 0; i < 3; i++) {
        if (x[i] != y[i]) return x[i] > y[i] ? 1 : -1;
    }
    return 0;
}

// El manifiesto tiene dos líneas: versión y URL del binario.
static bool fetch_manifest(char ver[16], char url[160]) {
    static char buf[512];
    buf[0] = '\0';
    man_ctx_t c = { buf, 0, (int)sizeof(buf) };
    esp_http_client_config_t hc;
    memset(&hc, 0, sizeof(hc));
    hc.url = TB_OTA_MANIFEST_URL;
    hc.timeout_ms = 15000;
    hc.crt_bundle_attach = esp_crt_bundle_attach;
    hc.event_handler = man_evt;
    hc.user_data = &c;
    esp_http_client_handle_t cl = esp_http_client_init(&hc);
    if (!cl) return false;
    esp_err_t err = esp_http_client_perform(cl);
    int code = esp_http_client_get_status_code(cl);
    esp_http_client_cleanup(cl);
    if (err != ESP_OK || code != 200) {
        snprintf(s_chk_msg, sizeof(s_chk_msg), "Sin manifiesto (HTTP %d)", code);
        return false;
    }
    char *l1 = buf;
    char *nl = strchr(buf, '\n');
    if (!nl) { snprintf(s_chk_msg, sizeof(s_chk_msg), "Manifiesto inválido"); return false; }
    *nl = '\0';
    char *l2 = nl + 1;
    while (*l2 == '\r' || *l2 == '\n' || *l2 == ' ') l2++;
    char *e2 = strpbrk(l2, "\r\n");
    if (e2) *e2 = '\0';
    char *e1 = strpbrk(l1, "\r ");
    if (e1) *e1 = '\0';
    snprintf(ver, 16, "%.15s", l1);
    snprintf(url, 160, "%.159s", l2);
    if (!ver[0] || strncmp(url, "https://", 8) != 0) {
        snprintf(s_chk_msg, sizeof(s_chk_msg), "Manifiesto inválido");
        return false;
    }
    return true;
}

static void ota_check_task(void *arg) {
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(60000)); // dejar arrancar Wi-Fi y SNTP
    for (;;) {
        if (!s_running) {
            char v[16] = {0}, u[160] = {0};
            if (fetch_manifest(v, u)) {
                int cmp = ver_cmp(v, TB_FW_VERSION);
                snprintf(s_chk_msg, sizeof(s_chk_msg), "Remota %s / actual %s", v, TB_FW_VERSION);
                ESP_LOGW(TAG, "OTA auto: remota=%s actual=%s -> %s", v, TB_FW_VERSION,
                         cmp > 0 ? "actualizando" : "sin cambios");
                if (cmp > 0) {
                    if (tb_ota_start(u) == ESP_OK) vTaskDelete(NULL); // libera su pila para la OTA
                }
            } else {
                ESP_LOGW(TAG, "OTA auto: %s", s_chk_msg);
            }
        }
        vTaskDelay(pdMS_TO_TICKS(6UL * 3600UL * 1000UL)); // cada 6 horas
    }
}

static void ota_check_once_task(void *arg) {
    (void)arg;
    char v[16] = {0}, u[160] = {0};
    if (fetch_manifest(v, u)) {
        int cmp = ver_cmp(v, TB_FW_VERSION);
        snprintf(s_chk_msg, sizeof(s_chk_msg),
                 cmp > 0 ? "Nueva %s disponible (actual %s)" : "Al día (%s)",
                 cmp > 0 ? v : TB_FW_VERSION, TB_FW_VERSION);
        if (cmp > 0 && !s_running) {
            tb_ota_start(u);
        }
    }
    vTaskDelete(NULL);
}

esp_err_t tb_ota_check_now(void) {
    if (s_running) return ESP_ERR_INVALID_STATE;
    snprintf(s_chk_msg, sizeof(s_chk_msg), "Comprobando GitHub...");
    return (xTaskCreate(ota_check_once_task, "tb_otaman", 6144, NULL, 2, NULL) == pdPASS) ? ESP_OK : ESP_FAIL;
}

void tb_ota_auto_start(void) {
    if (xTaskCreate(ota_check_task, "tb_otachk", 6144, NULL, 1, NULL) != pdPASS) {
        ESP_LOGE(TAG, "sin tarea de comprobación OTA");
    }
}
