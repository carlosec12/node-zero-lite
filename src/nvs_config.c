#include "nvs_config.h"
#include "nvs_flash.h"
#include "nvs.h"
#include <string.h>
#include <stdio.h>

#define TB_NVS_NAMESPACE   "tb_cfg"
#define TB_NVS_KEY_BLOB    "cfg_v3"
#define TB_NVS_KEY_PROFS   "profs_v1"
#define TB_NVS_KEY_AP_PSK  "ap_psk"
#define TB_NVS_KEY_ADM_PSK "adm_psk"

typedef struct {
    uint8_t           active_profile;
    tb_wifi_profile_t profiles[TB_MAX_WIFI_PROFILES];
} tb_profs_blob_t;

// Copia acotada y siempre terminada en NUL (sin avisos de truncado)
static void copy_cap(char *dst, size_t dst_len, const char *src) {
    size_t n = strlen(src);
    if (n >= dst_len) n = dst_len - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

esp_err_t tb_nvs_init(void) {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    return err;
}

void tb_config_set_defaults(tb_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = TB_MODE_REPEATER_ONLY;
    cfg->captive_enabled = 1;
    cfg->ap_channel = 6;
    cfg->ap_max_conn = 5;
    cfg->ap_hidden = 0;
    cfg->tx_pwr_qdbm = 80; // 20 dBm máx
    cfg->session_min = 0;  // 0 = sin límite de tiempo
    strncpy(cfg->ap_ssid, "ESP32-Repeater", TB_SSID_MAX);
    strncpy(cfg->ap_pass, "24801389", TB_PASS_MAX);
    strncpy(cfg->dns_primary, "1.1.1.1", sizeof(cfg->dns_primary) - 1);
    cfg->portal_url[0] = '\0';
    cfg->portal_pass[0] = '\0';
    strncpy(cfg->admin_pass, "24801389", sizeof(cfg->admin_pass) - 1);
    cfg->sta_mac[0] = '\0';
    cfg->cf_url[0] = '\0';
    cfg->cf_token[0] = '\0';
    cfg->cf_interval_s = 60;
    cfg->active_profile = 0;
}

esp_err_t tb_config_load(tb_config_t *cfg) {
    tb_config_set_defaults(cfg);

    nvs_handle_t h;
    esp_err_t err = nvs_open(TB_NVS_NAMESPACE, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return err;
    }

    size_t len = sizeof(*cfg);
    err = nvs_get_blob(h, TB_NVS_KEY_BLOB, cfg, &len);
    if (err != ESP_OK || len != sizeof(*cfg)) {
        tb_config_set_defaults(cfg);
    }

    // Cargar perfiles Wi-Fi desde clave independiente (inmune a cambios de cfg)
    tb_profs_blob_t pb = {0};
    size_t plen = sizeof(pb);
    if (nvs_get_blob(h, TB_NVS_KEY_PROFS, &pb, &plen) == ESP_OK && plen == sizeof(pb)) {
        cfg->active_profile = pb.active_profile;
        memcpy(cfg->profiles, pb.profiles, sizeof(cfg->profiles));
    }

    // Credenciales únicas de fábrica: priman sobre la cfg si existen
    char psk[65] = {0};
    size_t n = sizeof(psk);
    if (nvs_get_str(h, TB_NVS_KEY_AP_PSK, psk, &n) == ESP_OK && psk[0]) {
        copy_cap(cfg->ap_pass, sizeof(cfg->ap_pass), psk);
    }
    n = sizeof(psk);
    if (nvs_get_str(h, TB_NVS_KEY_ADM_PSK, psk, &n) == ESP_OK && psk[0]) {
        copy_cap(cfg->admin_pass, sizeof(cfg->admin_pass), psk);
    }

    nvs_close(h);
    return ESP_OK;
}

esp_err_t tb_provision_set(const char *ap_psk, const char *adm_psk) {
    nvs_handle_t h;
    esp_err_t err = nvs_open(TB_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    if (ap_psk && ap_psk[0]) err = nvs_set_str(h, TB_NVS_KEY_AP_PSK, ap_psk);
    else (void)nvs_erase_key(h, TB_NVS_KEY_AP_PSK);
    if (err == ESP_OK) {
        if (adm_psk && adm_psk[0]) err = nvs_set_str(h, TB_NVS_KEY_ADM_PSK, adm_psk);
        else (void)nvs_erase_key(h, TB_NVS_KEY_ADM_PSK);
    }
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

esp_err_t tb_config_save(const tb_config_t *cfg) {
    nvs_handle_t h;
    esp_err_t err = nvs_open(TB_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_blob(h, TB_NVS_KEY_BLOB, cfg, sizeof(*cfg));
    if (err == ESP_OK) {
        tb_profs_blob_t pb = { .active_profile = cfg->active_profile };
        memcpy(pb.profiles, cfg->profiles, sizeof(pb.profiles));
        err = nvs_set_blob(h, TB_NVS_KEY_PROFS, &pb, sizeof(pb));
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

esp_err_t tb_config_add_profile(tb_config_t *cfg, const char *ssid, const char *pass, uint8_t priority) {
    if (!cfg || !ssid || ssid[0] == '\0') return ESP_ERR_INVALID_ARG;

    // Buscar si ya existe para actualizarlo
    for (int i = 0; i < TB_MAX_WIFI_PROFILES; i++) {
        if (cfg->profiles[i].used && strncmp(cfg->profiles[i].ssid, ssid, TB_SSID_MAX) == 0) {
            if (pass && pass[0] != '\0') {
                strncpy(cfg->profiles[i].pass, pass, TB_PASS_MAX);
            }
            cfg->profiles[i].priority = priority;
            cfg->profiles[i].auto_join = 1;
            cfg->active_profile = (uint8_t)i;
            return ESP_OK;
        }
    }

    // Buscar hueco libre
    int slot = -1;
    for (int i = 0; i < TB_MAX_WIFI_PROFILES; i++) {
        if (!cfg->profiles[i].used) {
            slot = i;
            break;
        }
    }
    // Si está lleno, sobrescribir el de menor prioridad
    if (slot < 0) {
        slot = 0;
        for (int i = 1; i < TB_MAX_WIFI_PROFILES; i++) {
            if (cfg->profiles[i].priority < cfg->profiles[slot].priority) {
                slot = i;
            }
        }
    }

    memset(&cfg->profiles[slot], 0, sizeof(tb_wifi_profile_t));
    strncpy(cfg->profiles[slot].ssid, ssid, TB_SSID_MAX);
    strncpy(cfg->profiles[slot].pass, pass ? pass : "", TB_PASS_MAX);
    cfg->profiles[slot].priority = priority;
    cfg->profiles[slot].auto_join = 1;
    cfg->profiles[slot].used = 1;
    cfg->active_profile = (uint8_t)slot;
    return ESP_OK;
}

// ---- Marca blanca del portal ----
#define TB_NVS_KEY_BRAND    "brand_v4"
#define TB_NVS_KEY_BRAND_V3 "brand_v3"
#define TB_NVS_KEY_BRAND_V2 "brand_v2" // se migra al leer (es prefijo de v3/v4)
#define TB_NVS_KEY_FEATURES    "features_v4"
#define TB_NVS_KEY_FEATURES_V3 "features_v3"
#define TB_NVS_KEY_FEATURES_V2 "features_v2"
#define TB_NVS_KEY_FEATURES_V1 "features_v1"

// ---- Vouchers ----
#define TB_NVS_KEY_VOUCHERS "vouchers_v1"

esp_err_t tb_vouchers_load(tb_vouchers_t *v) {
    if (!v) return ESP_ERR_INVALID_ARG;
    memset(v, 0, sizeof(*v));
    nvs_handle_t h;
    if (nvs_open(TB_NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK) return ESP_ERR_NOT_FOUND;
    size_t len = sizeof(*v);
    esp_err_t err = nvs_get_blob(h, TB_NVS_KEY_VOUCHERS, v, &len);
    nvs_close(h);
    if (err == ESP_OK && len == sizeof(*v)) {
        if (v->count > TB_MAX_VOUCHERS) v->count = TB_MAX_VOUCHERS;
    } else {
        memset(v, 0, sizeof(*v));
    }
    return err;
}

esp_err_t tb_vouchers_save(const tb_vouchers_t *v) {
    if (!v) return ESP_ERR_INVALID_ARG;
    nvs_handle_t h;
    esp_err_t err = nvs_open(TB_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, TB_NVS_KEY_VOUCHERS, v, sizeof(*v));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

bool tb_voucher_redeem(const char *code, uint16_t *minutes) {
    if (!code || !code[0]) return false;
    tb_vouchers_t v;
    tb_vouchers_load(&v);
    for (int i = 0; i < v.count; i++) {
        if (!v.items[i].used && strcmp(v.items[i].code, code) == 0) {
            v.items[i].used = 1;
            if (tb_vouchers_save(&v) != ESP_OK) return false;
            if (minutes) *minutes = v.items[i].minutes;
            return true;
        }
    }
    return false;
}

esp_err_t tb_brand_load(tb_brand_t *b) {
    if (!b) return ESP_ERR_INVALID_ARG;
    memset(b, 0, sizeof(*b));
    snprintf(b->name, sizeof(b->name), "%s", "Node-Zero");
    snprintf(b->msg, sizeof(b->msg), "%s", "Conéctate para activar tu sesión.");
    snprintf(b->title, sizeof(b->title), "%s", "Acceso Wi-Fi");
    snprintf(b->icon, sizeof(b->icon), "%s", "📶");
    snprintf(b->accent, sizeof(b->accent), "%s", "#00E5A0");

    nvs_handle_t h;
    if (nvs_open(TB_NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK) return ESP_ERR_NOT_FOUND;
    tb_brand_t tmp = {0};
    size_t len = sizeof(tmp);
    esp_err_t err = nvs_get_blob(h, TB_NVS_KEY_BRAND, &tmp, &len);
    if (err != ESP_OK) {
        len = sizeof(tmp);
        err = nvs_get_blob(h, TB_NVS_KEY_BRAND_V3, &tmp, &len);
    }
    if (err != ESP_OK) {
        // Migración: los campos de la versión 2 son el prefijo de las siguientes
        len = sizeof(tmp);
        err = nvs_get_blob(h, TB_NVS_KEY_BRAND_V2, &tmp, &len);
    }
    nvs_close(h);
    if (err == ESP_OK) {
        *b = tmp;
        b->name[TB_BRAND_NAME_MAX] = '\0';
        b->msg[TB_BRAND_MSG_MAX] = '\0';
        b->terms[TB_BRAND_TERMS_MAX] = '\0';
        b->title[TB_BRAND_TITLE_MAX] = '\0';
        b->icon[TB_BRAND_ICON_MAX] = '\0';
        b->accent[sizeof(b->accent) - 1] = '\0';
        b->wa[sizeof(b->wa) - 1] = '\0';
        b->ig[sizeof(b->ig) - 1] = '\0';
        b->web[sizeof(b->web) - 1] = '\0';
        b->tt[sizeof(b->tt) - 1] = '\0';
        if (!b->name[0])   snprintf(b->name, sizeof(b->name), "%s", "Node-Zero");
        if (!b->title[0])  snprintf(b->title, sizeof(b->title), "%s", "Acceso Wi-Fi");
        if (!b->icon[0])   snprintf(b->icon, sizeof(b->icon), "%s", "📶");
        if (!b->accent[0]) snprintf(b->accent, sizeof(b->accent), "%s", "#00E5A0");
    }
    return err;
}

// Versión 1 del blob (solo el interruptor de anuncios), para migrar sin perder el ajuste
typedef struct { uint8_t adblock; } tb_features_v1_t;

esp_err_t tb_features_load(tb_features_t *f) {
    if (!f) return ESP_ERR_INVALID_ARG;
    memset(f, 0, sizeof(*f));
    f->tz = -3;
    f->open_h = f->close_h = 0;
    f->isolate = 1;
    f->proxy_port = 8080;
    nvs_handle_t h;
    if (nvs_open(TB_NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK) return ESP_ERR_NOT_FOUND;
    size_t len = sizeof(*f);
    esp_err_t err = nvs_get_blob(h, TB_NVS_KEY_FEATURES, f, &len);
    bool current = (err == ESP_OK && len >= (size_t)((char *)&f->no_video - (char *)f) && len <= sizeof(*f));
    bool v3 = false;
    if (!current) {
        memset(f, 0, sizeof(*f));
        len = sizeof(*f);
        err = nvs_get_blob(h, TB_NVS_KEY_FEATURES_V3, f, &len);
        if (err == ESP_OK && len >= (size_t)((char *)&f->open_auto - (char *)f)) {
            v3 = true; // venía de v3: conserva isolate/tz/proxy_port y open_auto queda 0
        } else {
            memset(f, 0, sizeof(*f));
            len = sizeof(*f);
            err = nvs_get_blob(h, TB_NVS_KEY_FEATURES_V2, f, &len);
            if (err != ESP_OK || len < 29) {
                memset(f, 0, sizeof(*f));
                tb_features_v1_t old;
                size_t olen = sizeof(old);
                if (nvs_get_blob(h, TB_NVS_KEY_FEATURES_V1, &old, &olen) == ESP_OK && olen == sizeof(old))
                    f->adblock = old.adblock;
                err = ESP_OK;
            }
        }
    }
    nvs_close(h);
    // Valores por defecto al migrar de v2/v1 (v3 ya los tenía guardados)
    if (!current && !v3) {
        f->isolate = 1;
        f->tz = -3;
        f->proxy_port = 8080;
    }
    f->site[TB_SITE_MAX] = '\0';
    if (f->tz < -12 || f->tz > 14) f->tz = -3;
    if (f->open_h > 23) f->open_h = 0;
    if (f->close_h > 23) f->close_h = 0;
    if (f->proxy_mode > 2) f->proxy_mode = 0;
    if (f->bw_kbps > 10000) f->bw_kbps = 0;
    return err;
}

esp_err_t tb_features_save(const tb_features_t *f) {
    if (!f) return ESP_ERR_INVALID_ARG;
    nvs_handle_t h;
    esp_err_t err = nvs_open(TB_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, TB_NVS_KEY_FEATURES, f, sizeof(*f));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

esp_err_t tb_brand_save(const tb_brand_t *b) {
    if (!b) return ESP_ERR_INVALID_ARG;
    nvs_handle_t h;
    esp_err_t err = nvs_open(TB_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, TB_NVS_KEY_BRAND, b, sizeof(*b));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

esp_err_t tb_config_factory_reset(void) {
    nvs_handle_t h;
    esp_err_t err = nvs_open(TB_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    char ap[65] = {0}, adm[33] = {0};
    size_t n = sizeof(ap);
    bool has_ap = (nvs_get_str(h, TB_NVS_KEY_AP_PSK, ap, &n) == ESP_OK && ap[0] != '\0');
    n = sizeof(adm);
    bool has_adm = (nvs_get_str(h, TB_NVS_KEY_ADM_PSK, adm, &n) == ESP_OK && adm[0] != '\0');
    err = nvs_erase_all(h);
    if (err == ESP_OK && has_ap) err = nvs_set_str(h, TB_NVS_KEY_AP_PSK, ap);
    if (err == ESP_OK && has_adm) err = nvs_set_str(h, TB_NVS_KEY_ADM_PSK, adm);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

esp_err_t tb_config_wifi_recover(void) {
    static tb_config_t cfg;
    esp_err_t err = tb_config_load(&cfg);
    if (err != ESP_OK) return err;
    memset(cfg.profiles, 0, sizeof(cfg.profiles));
    cfg.active_profile = 0;
    cfg.sta_mac[0] = '\0';
    return tb_config_save(&cfg);
}

// ---- Red abierta temporal: respaldo de la clave del AP ----
#define TB_NVS_KEY_AP_BAK "ap_bak"

bool tb_ap_pass_backup(const char *pass) {
    if (!pass || !pass[0]) return false;
    nvs_handle_t h;
    if (nvs_open(TB_NVS_NAMESPACE, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_str(h, TB_NVS_KEY_AP_BAK, pass);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}

bool tb_ap_pass_restore(char *out, size_t cap) {
    if (!out || cap < 2) return false;
    out[0] = '\0';
    nvs_handle_t h;
    if (nvs_open(TB_NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK) return false;
    size_t n = cap;
    esp_err_t err = nvs_get_str(h, TB_NVS_KEY_AP_BAK, out, &n);
    nvs_close(h);
    return err == ESP_OK && out[0] != '\0';
}
