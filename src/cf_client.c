#include "cf_client.h"
#include "wifi_repeater.h"
#include "form_utils.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "esp_system.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static const char *TAG = "tb_cf";
static tb_config_t *s_cfg = NULL;
static volatile bool s_scan_req = false;

// Acumulador del cuerpo HTTP: esp_http_client_perform() entrega los datos por
// eventos y descarta el cuerpo si no hay handler, así que se captura aquí.
typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
} tb_http_sink_t;

static esp_err_t cf_http_evt(esp_http_client_event_t *evt) {
    tb_http_sink_t *sink = (tb_http_sink_t *)evt->user_data;
    if (evt->event_id == HTTP_EVENT_ON_DATA && sink && sink->buf) {
        size_t room = sink->cap - sink->len - 1;
        size_t n = ((size_t)evt->data_len < room) ? (size_t)evt->data_len : room;
        if (n) {
            memcpy(sink->buf + sink->len, evt->data, n);
            sink->len += n;
            sink->buf[sink->len] = '\0';
        }
    }
    return ESP_OK;
}

static void apply_remote_cmd(const char *cmd) {
    if (!cmd || strcmp(cmd, "NOOP") == 0 || cmd[0] == '\0') return;
    ESP_LOGW(TAG, "Orden remota recibida: %s", cmd);

    char tmp[96] = {0};
    char ssid[TB_SSID_MAX + 1] = {0};
    char pass[TB_PASS_MAX + 1] = {0};
    bool need_restart = false;

    if (tb_form_get_field(cmd, "scan", tmp, sizeof(tmp)) && tmp[0] == '1') {
        s_scan_req = true;
    }
    if (tb_form_get_field(cmd, "kick", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        tb_wifi_kick_mac(tmp);
    }
    if (tb_form_get_field(cmd, "reboot", tmp, sizeof(tmp)) && tmp[0] == '1') {
        need_restart = true;
    }
    if (tb_form_get_field(cmd, "mode", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        int m = atoi(tmp);
        if (m >= 0 && m <= 3 && m != s_cfg->mode) {
            s_cfg->mode = (uint8_t)m;
            need_restart = true;
        }
    }
    if (tb_form_get_field(cmd, "captive", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        uint8_t c = (uint8_t)(atoi(tmp) ? 1 : 0);
        if (c != s_cfg->captive_enabled) {
            s_cfg->captive_enabled = c;
            need_restart = true;
        }
    }
    if (tb_form_get_field(cmd, "ap_ssid", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        tb_str_copy(s_cfg->ap_ssid, sizeof(s_cfg->ap_ssid), tmp);
        need_restart = true;
    }
    if (tb_form_get_field(cmd, "ap_pass", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        if (strlen(tmp) >= 8) {
            tb_str_copy(s_cfg->ap_pass, sizeof(s_cfg->ap_pass), tmp);
            need_restart = true;
        }
    }
    if (tb_form_get_field(cmd, "max_c", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        int mc = atoi(tmp);
        if (mc >= 1 && mc <= 8) s_cfg->ap_max_conn = (uint8_t)mc;
    }
    if (tb_form_get_field(cmd, "hidden", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        uint8_t h = (uint8_t)(atoi(tmp) ? 1 : 0);
        if (h != s_cfg->ap_hidden) {
            s_cfg->ap_hidden = h;
            need_restart = true;
        }
    }
    if (tb_form_get_field(cmd, "tx", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        int tx = atoi(tmp);
        if (tx >= 8 && tx <= 80 && tx != s_cfg->tx_pwr_qdbm) {
            s_cfg->tx_pwr_qdbm = (int8_t)tx;
            need_restart = true;
        }
    }
    if (tb_form_get_field(cmd, "sess_min", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        int sm = atoi(tmp);
        if (sm >= 0 && sm <= 1440) {
            s_cfg->session_min = (uint16_t)sm;
            tb_wifi_set_session_min((uint16_t)sm);
        }
    }
    if (tb_form_get_field(cmd, "dns", tmp, sizeof(tmp)) && tmp[0] != '\0') {
        tb_str_copy(s_cfg->dns_primary, sizeof(s_cfg->dns_primary), tmp);
    }
    if (tb_form_get_field(cmd, "sta_mac", tmp, sizeof(tmp))) {
        if (strcmp(s_cfg->sta_mac, tmp) != 0) {
            tb_str_copy(s_cfg->sta_mac, sizeof(s_cfg->sta_mac), tmp);
            need_restart = true;
        }
    }
    if (tb_form_get_field(cmd, "portal_url", tmp, sizeof(tmp))) {
        tb_str_copy(s_cfg->portal_url, sizeof(s_cfg->portal_url), tmp);
    }
    if (tb_form_get_field(cmd, "portal_pass", tmp, sizeof(tmp))) {
        tb_str_copy(s_cfg->portal_pass, sizeof(s_cfg->portal_pass), tmp);
    }
    if (tb_form_get_field(cmd, "ssid", ssid, sizeof(ssid)) && ssid[0] != '\0') {
        tb_form_get_field(cmd, "pass", pass, sizeof(pass));
        tb_config_add_profile(s_cfg, ssid, pass, 100);
        tb_config_save(s_cfg);
        tb_wifi_repeater_connect(ssid, pass);
    }

    tb_config_save(s_cfg);
    if (need_restart) {
        vTaskDelay(pdMS_TO_TICKS(500));
        esp_restart();
    }
}

static void cf_sync_task(void *arg) {
    char url[128];
    char auth[80];
    char post_buf[1280];
    char scan_buf[700];
    char resp_buf[384];

    while (1) {
        uint32_t interval_s = (s_cfg->cf_interval_s >= 5) ? s_cfg->cf_interval_s : 15;
        vTaskDelay(pdMS_TO_TICKS(interval_s * 1000));

        if (s_cfg->cf_url[0] == '\0') continue;

        tb_net_status_t st;
        tb_wifi_repeater_get_status(&st);
        if (!st.sta_connected) continue;

        if (s_scan_req) {
            s_scan_req = false;
            tb_wifi_scan_json(scan_buf, sizeof(scan_buf));
        } else {
            strcpy(scan_buf, "[]");
        }

        snprintf(url, sizeof(url), "%s/api/sync", s_cfg->cf_url);
        snprintf(auth, sizeof(auth), "Bearer %s", s_cfg->cf_token);

        char ssid_e[200], ap_e[200], dns_e[80], mac_e[80], url_e[400];
        tb_json_escape(st.connected_ssid, ssid_e, sizeof(ssid_e));
        tb_json_escape(s_cfg->ap_ssid, ap_e, sizeof(ap_e));
        tb_json_escape(s_cfg->dns_primary, dns_e, sizeof(dns_e));
        tb_json_escape(s_cfg->sta_mac, mac_e, sizeof(mac_e));
        tb_json_escape(s_cfg->portal_url, url_e, sizeof(url_e));

        int plen = snprintf(post_buf, sizeof(post_buf),
            "{\"sta\":%s,\"napt\":%s,\"clients\":%u,\"ch\":%u,\"mode\":%u,"
            "\"sta_ip\":\"%s\",\"ssid\":\"%s\",\"ap_ssid\":\"%s\","
            "\"dns\":\"%s\",\"sta_mac\":\"%s\",\"captive\":%u,\"hidden\":%u,"
            "\"tx\":%d,\"sess_min\":%u,\"portal_url\":\"%s\",\"max_c\":%u,\"scan\":%s}",
            st.sta_connected ? "true" : "false",
            st.napt_active ? "true" : "false",
            st.ap_clients,
            st.channel,
            s_cfg->mode,
            st.sta_ip,
            ssid_e,
            ap_e,
            dns_e,
            mac_e,
            s_cfg->captive_enabled,
            s_cfg->ap_hidden,
            (int)s_cfg->tx_pwr_qdbm,
            (unsigned)s_cfg->session_min,
            url_e,
            s_cfg->ap_max_conn,
            scan_buf
        );

        tb_http_sink_t sink = { .buf = resp_buf, .len = 0, .cap = sizeof(resp_buf) };
        resp_buf[0] = '\0';
        esp_http_client_config_t hcfg = {
            .url = url,
            .method = HTTP_METHOD_POST,
            .timeout_ms = 6000,
            .crt_bundle_attach = esp_crt_bundle_attach,
            .event_handler = cf_http_evt,
            .user_data = &sink,
        };

        esp_http_client_handle_t client = esp_http_client_init(&hcfg);
        if (!client) continue;

        esp_http_client_set_header(client, "Content-Type", "application/json");
        if (s_cfg->cf_token[0] != '\0') {
            esp_http_client_set_header(client, "Authorization", auth);
        }
        esp_http_client_set_post_field(client, post_buf, plen);

        if (esp_http_client_perform(client) == ESP_OK) {
            int code = esp_http_client_get_status_code(client);
            if (code == 200) {
                if (sink.len > 0) apply_remote_cmd(sink.buf);
            } else {
                ESP_LOGW(TAG, "Cloudflare sync HTTP %d", code);
            }
        }
        esp_http_client_cleanup(client);
    }
}

esp_err_t tb_cf_client_start(tb_config_t *cfg) {
    s_cfg = cfg;
    if (!cfg || cfg->cf_url[0] == '\0') {
        return ESP_OK; // No configurado: modo 100% local
    }
    if (strncmp(cfg->cf_url, "http://", 7) != 0 && strncmp(cfg->cf_url, "https://", 8) != 0) {
        ESP_LOGW(TAG, "cf_url inválida (se requiere http/https): %s", cfg->cf_url);
        return ESP_OK;
    }
    // 16 KB: el handshake TLS de esp_http_client + buffers locales lo requieren
    BaseType_t ok = xTaskCreate(cf_sync_task, "tb_cf", 16384, NULL, 3, NULL);
    return (ok == pdPASS) ? ESP_OK : ESP_FAIL;
}
