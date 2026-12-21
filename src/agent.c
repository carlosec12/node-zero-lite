#include "agent.h"
#include "form_utils.h"
#include "esp_log.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "esp_timer.h"
#include "nvs.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static const char *TAG = "tb_agent";

// ---------------- Configuración persistente (namespace propio) ----------------
#define AGENT_NS    "tb_agent"
#define AGENT_KEY   "cfg_v1"
#define AGENT_MAGIC 0x4E5A4147u // "NZAG"

typedef struct {
    uint32_t magic;
    uint8_t  on;
    uint16_t max_tokens;
    char     url[128];    // endpoint completo, p. ej. https://api.openai.com/v1/chat/completions
    char     model[48];
    char     key[160];
} tb_agent_cfg_t;

static tb_agent_cfg_t s_cfg;

static void cfg_defaults(void) {
    memset(&s_cfg, 0, sizeof(s_cfg));
    s_cfg.magic = AGENT_MAGIC;
    s_cfg.on = 0;
    s_cfg.max_tokens = 220;
}

static void cfg_load(void) {
    cfg_defaults();
    nvs_handle_t h;
    if (nvs_open(AGENT_NS, NVS_READONLY, &h) != ESP_OK) return;
    tb_agent_cfg_t tmp;
    size_t len = sizeof(tmp);
    if (nvs_get_blob(h, AGENT_KEY, &tmp, &len) == ESP_OK && len == sizeof(tmp) && tmp.magic == AGENT_MAGIC) {
        s_cfg = tmp;
    }
    nvs_close(h);
    s_cfg.url[sizeof(s_cfg.url) - 1] = '\0';
    s_cfg.model[sizeof(s_cfg.model) - 1] = '\0';
    s_cfg.key[sizeof(s_cfg.key) - 1] = '\0';
    if (s_cfg.max_tokens < 32 || s_cfg.max_tokens > 1024) s_cfg.max_tokens = 220;
}

static esp_err_t cfg_save(void) {
    nvs_handle_t h;
    esp_err_t err = nvs_open(AGENT_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, AGENT_KEY, &s_cfg, sizeof(s_cfg));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

// ---------------- Estado y buffers (estáticos) ----------------
enum { AG_IDLE = 0, AG_BUSY = 1, AG_OK = 2, AG_ERR = 3 };

static SemaphoreHandle_t s_sem;
static volatile uint8_t  s_state = AG_IDLE;
static char     s_reply[512];
static char     s_err[64];
static uint32_t s_ms;
static char     s_msg[192];
static char     s_body[1536];
static char     s_resp[3072];
static int      s_resp_len;
static volatile uint8_t s_job = 0;      // 0 = chat, 1 = lista de modelos
static char     s_models[1024] = "[]";
static char     s_models_err[48];
static volatile uint8_t s_models_state = AG_IDLE;

static esp_err_t http_evt(esp_http_client_event_t *e) {
    if (e->event_id == HTTP_EVENT_ON_DATA && e->data && e->data_len > 0) {
        size_t left = sizeof(s_resp) - 1 - (size_t)s_resp_len;
        int n = (e->data_len < (int)left) ? e->data_len : (int)left;
        if (n > 0) {
            memcpy(s_resp + s_resp_len, e->data, (size_t)n);
            s_resp_len += n;
            s_resp[s_resp_len] = '\0';
        }
    }
    return ESP_OK;
}

// Extrae el primer "content":"..." de la respuesta JSON (API estilo OpenAI).
static bool json_content(const char *src, char *out, size_t cap) {
    const char *p = strstr(src, "\"content\"");
    if (!p) return false;
    p = strchr(p, ':');
    if (!p) return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return false;
    p++;
    size_t o = 0;
    while (*p && o + 1 < cap) {
        if (*p == '\\' && p[1]) {
            p++;
            char c = *p;
            if (c == 'n') out[o++] = '\n';
            else if (c == 't') out[o++] = '\t';
            else if (c == 'r') out[o++] = '\r';
            else out[o++] = c;
            p++;
        } else if (*p == '"') {
            break;
        } else {
            out[o++] = *p++;
        }
    }
    out[o] = '\0';
    return o > 0;
}

static void set_err(const char *e) {
    snprintf(s_err, sizeof(s_err), "%s", e ? e : "");
    s_state = AG_ERR;
}

static void run_chat(void) {
    int64_t t0 = esp_timer_get_time();
    s_reply[0] = '\0';
    s_err[0] = '\0';
    s_ms = 0;
    if (!s_cfg.on) { set_err("Agente apagado"); return; }
    if (!s_cfg.url[0] || !s_cfg.key[0] || !s_cfg.model[0]) { set_err("Configura URL, modelo y clave"); return; }

    char sys_e[300], msg_e[1152], model_e[120];
    tb_json_escape("Eres el asistente del repetidor Wi-Fi Node-Zero. Responde breve, claro y en español; "
                   "si te preguntan por el equipo, da datos útiles del panel (clientes, portal, vouchers, proxy).",
                   sys_e, sizeof(sys_e));
    tb_json_escape(s_msg, msg_e, sizeof(msg_e));
    tb_json_escape(s_cfg.model, model_e, sizeof(model_e));
    int bl = snprintf(s_body, sizeof(s_body),
        "{\"model\":\"%s\",\"max_tokens\":%u,\"messages\":[{\"role\":\"system\",\"content\":\"%s\"},"
        "{\"role\":\"user\",\"content\":\"%s\"}]}",
        model_e, (unsigned)s_cfg.max_tokens, sys_e, msg_e);
    if (bl <= 0 || bl >= (int)sizeof(s_body)) { set_err("Mensaje demasiado largo"); return; }

    s_resp_len = 0;
    s_resp[0] = '\0';
    esp_http_client_config_t hc;
    memset(&hc, 0, sizeof(hc));
    hc.url = s_cfg.url;
    hc.timeout_ms = 25000;
    hc.event_handler = http_evt;
    hc.method = HTTP_METHOD_POST;
    if (strncmp(s_cfg.url, "https://", 8) == 0) hc.crt_bundle_attach = esp_crt_bundle_attach;
    if (strncmp(s_cfg.url, "https://", 8) == 0) {
        for (int w = 0; w < 15 && time(NULL) < 1700000000; w++) vTaskDelay(pdMS_TO_TICKS(1000));
    }

    esp_http_client_handle_t cl = esp_http_client_init(&hc);
    if (!cl) { set_err("No se pudo iniciar HTTP"); return; }
    char auth[180];
    snprintf(auth, sizeof(auth), "Bearer %s", s_cfg.key);
    esp_http_client_set_header(cl, "Content-Type", "application/json");
    esp_http_client_set_header(cl, "Authorization", auth);
    esp_http_client_set_post_field(cl, s_body, bl);
    esp_err_t err = esp_http_client_perform(cl);
    int code = esp_http_client_get_status_code(cl);
    esp_http_client_cleanup(cl);

    s_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
    if (err != ESP_OK) { set_err(esp_err_to_name(err)); return; }
    if (code != 200) {
        char e[48];
        snprintf(e, sizeof(e), "HTTP %d", code);
        set_err(e);
        return;
    }
    if (!json_content(s_resp, s_reply, sizeof(s_reply))) { set_err("Respuesta sin contenido"); return; }
    s_state = AG_OK;
    ESP_LOGW(TAG, "respuesta del agente en %u ms", (unsigned)s_ms);
}

static void run_models(void) {
    s_models_state = AG_BUSY;
    s_models_err[0] = '\0';
    snprintf(s_models, sizeof(s_models), "[]");
    char murl[160];
    size_t ul = strlen(s_cfg.url);
    static const char suf[] = "/chat/completions";
    size_t sl = sizeof(suf) - 1;
    if (ul > sl && strcmp(s_cfg.url + ul - sl, suf) == 0) {
        snprintf(murl, sizeof(murl), "%.*s/models", (int)(ul - sl), s_cfg.url);
    } else {
        snprintf(s_models_err, sizeof(s_models_err), "La URL debe terminar en /chat/completions");
        s_models_state = AG_ERR;
        return;
    }
    if (!s_cfg.key[0]) {
        snprintf(s_models_err, sizeof(s_models_err), "Falta la clave de API");
        s_models_state = AG_ERR;
        return;
    }
    s_resp_len = 0;
    s_resp[0] = '\0';
    esp_http_client_config_t hc;
    memset(&hc, 0, sizeof(hc));
    hc.url = murl;
    hc.timeout_ms = 15000;
    hc.event_handler = http_evt;
    if (strncmp(murl, "https://", 8) == 0) hc.crt_bundle_attach = esp_crt_bundle_attach;
    if (strncmp(murl, "https://", 8) == 0) {
        for (int w = 0; w < 15 && time(NULL) < 1700000000; w++) vTaskDelay(pdMS_TO_TICKS(1000));
    }
    esp_http_client_handle_t cl = esp_http_client_init(&hc);
    if (!cl) { snprintf(s_models_err, sizeof(s_models_err), "No se pudo iniciar HTTP"); s_models_state = AG_ERR; return; }
    char auth[180];
    snprintf(auth, sizeof(auth), "Bearer %s", s_cfg.key);
    esp_http_client_set_header(cl, "Authorization", auth);
    esp_err_t err = esp_http_client_perform(cl);
    int code = esp_http_client_get_status_code(cl);
    esp_http_client_cleanup(cl);
    if (err != ESP_OK || code != 200) {
        snprintf(s_models_err, sizeof(s_models_err), "HTTP %d", code);
        s_models_state = AG_ERR;
        return;
    }
    size_t pos = 0;
    s_models[pos++] = '[';
    s_models[pos] = '\0';
    int n = 0;
    const char *p = s_resp;
    while ((p = strstr(p, "\"id\"")) != NULL) {
        p += 4;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p != ':') continue;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p != '"') continue;
        p++;
        const char *e = strchr(p, '"');
        if (!e) break;
        const char *id = p;
        size_t il = (size_t)(e - p);
        p = e + 1;
        if (il > 7 && strncmp(id, "models/", 7) == 0) { id += 7; il -= 7; }
        if (il == 0 || il > 60) continue;
        int w = snprintf(s_models + pos, sizeof(s_models) - pos, "%s\"%.*s\"", n ? "," : "", (int)il, id);
        if (w <= 0 || pos + (size_t)w >= sizeof(s_models) - 2) break;
        pos += (size_t)w;
        n++;
    }
    if (n == 0) {
        snprintf(s_models, sizeof(s_models), "[]");
        snprintf(s_models_err, sizeof(s_models_err), "La API no devolvió modelos");
        s_models_state = AG_ERR;
    } else {
        snprintf(s_models + pos, sizeof(s_models) - pos, "]");
        s_models_state = AG_OK;
        ESP_LOGW(TAG, "modelos de la API: %d", n);
    }
}

static void agent_task(void *arg) {
    (void)arg;
    for (;;) {
        if (xSemaphoreTake(s_sem, portMAX_DELAY) != pdTRUE) continue;
        if (s_job == 1) {
            s_job = 0;
            run_models();
            continue;
        }
        run_chat();
        s_state = (s_state == AG_BUSY) ? AG_ERR : s_state;
    }
}

void tb_agent_start(void) {
    cfg_load();
    s_sem = xSemaphoreCreateBinary();
    if (!s_sem) { ESP_LOGE(TAG, "sin semáforo"); return; }
    if (xTaskCreate(agent_task, "tb_agent", 8192, NULL, 2, NULL) != pdPASS) {
        ESP_LOGE(TAG, "sin tarea del agente");
        return;
    }
    ESP_LOGW(TAG, "agente listo (on=%u, url=%s)", (unsigned)s_cfg.on, s_cfg.url[0] ? s_cfg.url : "-");
}

bool tb_agent_ask(const char *msg) {
    if (!s_sem || !msg || !msg[0]) return false;
    if (s_state == AG_BUSY) return false;
    snprintf(s_msg, sizeof(s_msg), "%s", msg);
    s_state = AG_BUSY;
    s_reply[0] = '\0';
    s_err[0] = '\0';
    xSemaphoreGive(s_sem);
    return true;
}

bool tb_agent_models_start(void) {
    if (!s_sem) return false;
    if (s_state == AG_BUSY || s_models_state == AG_BUSY) return false;
    s_job = 1;
    s_models_state = AG_BUSY;
    s_models_err[0] = '\0';
    xSemaphoreGive(s_sem);
    return true;
}

int tb_agent_models_status_json(char *out, size_t cap) {
    if (!out || cap < 32) return 0;
    static char me[200];
    tb_json_escape(s_models_err, me, sizeof(me));
    int n = snprintf(out, cap, "{\"busy\":%u,\"state\":%u,\"err\":\"%s\",\"models\":%s}",
                     (unsigned)(s_models_state == AG_BUSY ? 1 : 0), (unsigned)s_models_state, me, s_models);
    if (n < 0 || (size_t)n >= cap) n = (int)cap - 1;
    return n;
}

int tb_agent_status_json(char *out, size_t cap) {
    if (!out || cap < 32) return 0;
    static char rep_e[1100], err_e[200];
    tb_json_escape(s_reply, rep_e, sizeof(rep_e));
    tb_json_escape(s_err, err_e, sizeof(err_e));
    int n = snprintf(out, cap, "{\"busy\":%u,\"state\":%u,\"reply\":\"%s\",\"err\":\"%s\",\"ms\":%u}",
                     (unsigned)(s_state == AG_BUSY ? 1 : 0), (unsigned)s_state, rep_e, err_e,
                     (unsigned)s_ms);
    if (n < 0 || (size_t)n >= cap) n = (int)cap - 1;
    return n;
}

int tb_agent_config_json(char *out, size_t cap) {
    if (!out || cap < 32) return 0;
    static char url_e[300], model_e[120];
    tb_json_escape(s_cfg.url, url_e, sizeof(url_e));
    tb_json_escape(s_cfg.model, model_e, sizeof(model_e));
    int n = snprintf(out, cap,
                     "{\"on\":%u,\"url\":\"%s\",\"model\":\"%s\",\"key_set\":%s,\"max_tokens\":%u}",
                     (unsigned)s_cfg.on, url_e, model_e, s_cfg.key[0] ? "true" : "false",
                     (unsigned)s_cfg.max_tokens);
    if (n < 0 || (size_t)n >= cap) n = (int)cap - 1;
    return n;
}

// ---------------- Ajustes desde el panel (llamados por web_server) ----------------
void tb_agent_apply(const char *on, const char *url, const char *model, const char *key,
                    const char *max_tokens, bool clear_key) {
    if (on) s_cfg.on = (uint8_t)(atoi(on) ? 1 : 0);
    if (url) snprintf(s_cfg.url, sizeof(s_cfg.url), "%s", url);
    if (model) snprintf(s_cfg.model, sizeof(s_cfg.model), "%s", model);
    if (key && key[0]) snprintf(s_cfg.key, sizeof(s_cfg.key), "%s", key);
    else if (clear_key) s_cfg.key[0] = '\0';
    if (max_tokens && max_tokens[0]) {
        int mt = atoi(max_tokens);
        if (mt >= 32 && mt <= 1024) s_cfg.max_tokens = (uint16_t)mt;
    }
    cfg_save();
}
