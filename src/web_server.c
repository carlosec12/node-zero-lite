#include "web_server.h"
#include "wifi_repeater.h"
#include "captive_dns.h"
#include "net_probe.h"
#include "web_index.h"
#include "qr_lib.h"
#include "form_utils.h"
#include "ota_update.h"
#include "version.h"
#include "storage.h"
#include "stats.h"
#include "proxy.h"
#include "firewall.h"
#include "led_btn.h"
#include "pago.h"
#include "events.h"
#include "catalog.h"
#include "esp_http_server.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_ota_ops.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static tb_config_t *s_cfg = NULL;
static tb_brand_t s_brand;
static tb_features_t s_features;

#define TB_LOGO_PATH "/storage/logo.img"
#define TB_LOGO_MAX  24576

// Hora local aproximada (0..23) según la zona configurada; -1 si el reloj no se sincronizó
static int local_hour(void) {
    time_t t = time(NULL);
    if (t < 1700000000) return -1; // reloj sin sincronizar (SNTP)
    int64_t s = (int64_t)t + (int64_t)s_features.tz * 3600;
    s %= 86400;
    if (s < 0) s += 86400;
    return (int)(s / 3600);
}

// Horario comercial: open_h == close_h => abierto siempre. Soporta horario nocturno (ej. 20 -> 3)
static bool schedule_open(void) {
    int oh = s_features.open_h, ch = s_features.close_h;
    if (oh == ch) return true;
    int h = local_hour();
    if (h < 0) return true; // sin hora fiable: no bloquear el servicio
    if (oh < ch) return h >= oh && h < ch;
    return h >= oh || h < ch;
}

static bool logo_exists(void) {
    FILE *fp = fopen(TB_LOGO_PATH, "rb");
    if (!fp) return false;
    fclose(fp);
    return true;
}

// Aplica en caliente la política de red (portal real, aislamiento y límite de banda)
static void apply_net_policy(void) {
    bool portal = s_cfg && s_cfg->captive_enabled && s_cfg->mode != TB_MODE_PURE_REPEATER;
    bool iso = (s_features.isolate != 0) && (s_cfg && s_cfg->mode != TB_MODE_PURE_REPEATER);
    tb_fw_set_policy(portal, iso, s_features.bw_kbps);
    tb_proxy_set_mode(s_features.proxy_mode, s_features.proxy_sel);
    tb_stats_set_tz(s_features.tz);
}

// ---- Protección contra fuerza bruta (por IP) ----
#define TB_AUTH_SLOTS     4
#define TB_AUTH_MAX_TRIES 5
#define TB_AUTH_LOCK_BASE 60   // segundos
#define TB_AUTH_LOCK_MAX  900  // 15 min

typedef struct {
    uint32_t ip;
    uint8_t  fails;
    uint32_t lock_until;
    uint8_t  used;
} tb_auth_guard_t;

static tb_auth_guard_t s_admin_guard[TB_AUTH_SLOTS];
static tb_auth_guard_t s_portal_guard[TB_AUTH_SLOTS];

static uint32_t now_s(void) { return (uint32_t)(esp_timer_get_time() / 1000000ULL); }

// Comparación en tiempo constante (evita filtrado por temporización)
static bool ct_eq(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    size_t n  = (la > lb) ? la : lb;
    unsigned char diff = (unsigned char)(la ^ lb);
    for (size_t i = 0; i < n; i++) {
        char ca = (i < la) ? a[i] : 0;
        char cb = (i < lb) ? b[i] : 0;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

static tb_auth_guard_t *guard_slot(tb_auth_guard_t *arr, uint32_t ip) {
    tb_auth_guard_t *slot = NULL;
    for (int i = 0; i < TB_AUTH_SLOTS; i++) {
        if (arr[i].used && arr[i].ip == ip) return &arr[i];
        if (!arr[i].used && !slot) slot = &arr[i];
    }
    if (!slot) {
        slot = &arr[0];
        for (int i = 1; i < TB_AUTH_SLOTS; i++) if (arr[i].lock_until < slot->lock_until) slot = &arr[i];
        memset(slot, 0, sizeof(*slot));
    }
    slot->used = 1;
    slot->ip = ip;
    return slot;
}

static bool guard_locked(tb_auth_guard_t *arr, uint32_t ip, uint32_t *retry_s) {
    tb_auth_guard_t *g = guard_slot(arr, ip);
    uint32_t now = now_s();
    if (g->lock_until > now) { if (retry_s) *retry_s = g->lock_until - now; return true; }
    return false;
}

static void guard_fail(tb_auth_guard_t *arr, uint32_t ip) {
    tb_auth_guard_t *g = guard_slot(arr, ip);
    if (g->fails < 255) g->fails++;
    if (g->fails >= TB_AUTH_MAX_TRIES) {
        uint32_t lock = TB_AUTH_LOCK_BASE;
        for (int i = TB_AUTH_MAX_TRIES; i < g->fails && lock < TB_AUTH_LOCK_MAX; i++) lock *= 2;
        if (lock > TB_AUTH_LOCK_MAX) lock = TB_AUTH_LOCK_MAX;
        g->lock_until = now_s() + lock;
    }
}

static void guard_ok(tb_auth_guard_t *arr, uint32_t ip) {
    tb_auth_guard_t *g = guard_slot(arr, ip);
    g->fails = 0;
    g->lock_until = 0;
}

static bool send_locked(httpd_req_t *req, uint32_t retry_s) {
    char ra[12];
    snprintf(ra, sizeof(ra), "%u", (unsigned)retry_s);
    httpd_resp_set_status(req, "429 Too Many Requests");
    httpd_resp_set_hdr(req, "Retry-After", ra);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"LOCKED\"}");
    return false;
}

// snprintf devuelve lo que habría escrito: nunca enviar más que el buffer
static int clamp_len(int n, size_t buf_len) {
    if (n < 0) return 0;
    if ((size_t)n >= buf_len) return (int)buf_len - 1;
    return n;
}

static void set_sec_headers(httpd_req_t *req, bool admin) {
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(req, "X-Frame-Options", admin ? "DENY" : "SAMEORIGIN");
    httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer");
    httpd_resp_set_hdr(req, "Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    if (admin) {
        httpd_resp_set_hdr(req, "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    }
}

static uint32_t get_req_ip(httpd_req_t *req) {
    int fd = httpd_req_to_sockfd(req);
    if (fd < 0) return 0;
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    if (getpeername(fd, (struct sockaddr *)&addr, &len) == 0 && addr.sin_family == AF_INET) {
        return addr.sin_addr.s_addr;
    }
    return 0;
}

static esp_err_t save_error(httpd_req_t *req, const char *code) {
    tb_led_flash_error();
    char buf[64];
    httpd_resp_set_type(req, "application/json");
    snprintf(buf, sizeof(buf), "{\"ok\":false,\"err\":\"%s\"}", code);
    return httpd_resp_sendstr(req, buf);
}

static bool check_admin_auth(httpd_req_t *req) {
    uint32_t ip = get_req_ip(req);
    uint32_t retry = 0;
    if (guard_locked(s_admin_guard, ip, &retry)) return send_locked(req, retry);
    // Nunca sin clave: si NVS quedó corrupto se deniega en vez de abrir el panel
    if (!s_cfg || s_cfg->admin_pass[0] == '\0') {
        httpd_resp_set_status(req, "503 Service Unavailable");
        httpd_resp_set_type(req, "application/json");
        httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"NO_ADMIN_PASS\"}");
        return false;
    }
    char hdr[40] = {0};
    if (httpd_req_get_hdr_value_str(req, "X-Admin-Pass", hdr, sizeof(hdr)) == ESP_OK &&
        ct_eq(hdr, s_cfg->admin_pass)) {
        guard_ok(s_admin_guard, ip);
        return true;
    }
    guard_fail(s_admin_guard, ip);
    httpd_resp_set_status(req, "401 Unauthorized");
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"AUTH\"}");
    return false;
}

static esp_err_t captive_root_handler(httpd_req_t *req) {
    set_sec_headers(req, false);
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, TB_CAPTIVE_HTML, sizeof(TB_CAPTIVE_HTML) - 1);
}

static esp_err_t admin_handler(httpd_req_t *req) {
    set_sec_headers(req, true);
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, TB_INDEX_HTML, sizeof(TB_INDEX_HTML) - 1);
}

static esp_err_t redirect_handler(httpd_req_t *req) {
    uint32_t ip = get_req_ip(req);
    if (tb_portal_is_ip_authed(ip)) {
        if (strstr(req->uri, "hotspot-detect")) {
            httpd_resp_set_type(req, "text/html");
            return httpd_resp_sendstr(req, "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>");
        }
        httpd_resp_set_status(req, "204 No Content");
        return httpd_resp_send(req, NULL, 0);
    }
    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", "http://192.168.4.1/");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, NULL, 0);
}

static esp_err_t http_404_error_handler(httpd_req_t *req, httpd_err_code_t err) {
    (void)err;
    return redirect_handler(req);
}

// ===================== Recursos públicos (portal / QR / PAC / logo) =====================

// Logo del negocio (subido desde el panel; se redimensiona en el navegador antes de subirlo)
static esp_err_t logo_get_handler(httpd_req_t *req) {
    FILE *fp = fopen(TB_LOGO_PATH, "rb");
    if (!fp) {
        httpd_resp_set_status(req, "404 Not Found");
        httpd_resp_set_type(req, "text/plain");
        return httpd_resp_sendstr(req, "sin logo");
    }
    uint8_t m[4] = {0};
    size_t got = fread(m, 1, sizeof(m), fp);
    fseek(fp, 0, SEEK_SET);
    const char *ct = "application/octet-stream";
    if (got >= 4 && m[0] == 0x89 && m[1] == 'P' && m[2] == 'N' && m[3] == 'G') ct = "image/png";
    else if (got >= 3 && m[0] == 0xFF && m[1] == 0xD8 && m[2] == 0xFF) ct = "image/jpeg";
    httpd_resp_set_type(req, ct);
    httpd_resp_set_hdr(req, "Cache-Control", "no-cache");
    static char chunk[1024];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
        if (httpd_resp_send_chunk(req, chunk, n) != ESP_OK) { fclose(fp); return ESP_FAIL; }
    }
    fclose(fp);
    return httpd_resp_send_chunk(req, NULL, 0);
}

// Librería de QR (MIT, incluida en el firmware) para el cartel imprimible del Wi-Fi
static esp_err_t qr_js_handler(httpd_req_t *req) {
    httpd_resp_set_type(req, "application/javascript; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "public, max-age=86400");
    return httpd_resp_send(req, TB_QR_JS, sizeof(TB_QR_JS) - 1);
}

// Archivo PAC para que los dispositivos usen el proxy del equipo automáticamente
static esp_err_t proxy_pac_handler(httpd_req_t *req) {
    static char pac[520];
    uint16_t port = s_features.proxy_port ? s_features.proxy_port : 8080;
    int n;
    if (s_features.proxy_mode == 0 || port == 0 || tb_proxy_active_idx() < 0) {
        n = snprintf(pac, sizeof(pac), "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n");
    } else {
        n = snprintf(pac, sizeof(pac),
            "function FindProxyForURL(url, host) {\n"
            "  if (isPlainHostName(host) || dnsDomainIs(host, \"192.168.4.1\") || dnsDomainIs(host, \"localhost\")) return \"DIRECT\";\n"
            "  if (shExpMatch(url, \"http://192.168.4.1*\")) return \"DIRECT\";\n"
            "  return \"PROXY 192.168.4.1:%u; DIRECT\";\n"
            "}\n", (unsigned)port);
    }
    httpd_resp_set_type(req, "application/x-ns-proxy-autoconfig");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, pac, clamp_len(n, sizeof(pac)));
}

// Lead del portal: nombre + WhatsApp con consentimiento (sin contraseñas ni datos sensibles)
static esp_err_t lead_post_handler(httpd_req_t *req) {
    if (!s_features.leads_on) return save_error(req, "LEADS_OFF");
    static uint32_t s_last_lead_s = 0;
    uint32_t now = now_s();
    if (s_last_lead_s && (now - s_last_lead_s) < 2) return save_error(req, "LEAD_BUSY");
    char body[256];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char name[24] = {0}, phone[20] = {0}, cons[4] = {0};
    tb_form_get_field(body, "name", name, sizeof(name));
    tb_form_get_field(body, "phone", phone, sizeof(phone));
    tb_form_get_field(body, "consent", cons, sizeof(cons));
    if (strcmp(cons, "1") != 0) return save_error(req, "CONSENT");
    int total = tb_leads_append(name, phone);
    if (total < 0) return save_error(req, "LEAD_INVALID");
    s_last_lead_s = now;
    char evd[64];
    snprintf(evd, sizeof(evd), "%s · %s", name, phone);
    tb_event_push(TB_EV_LEAD_NEW, "Nuevo lead captado", evd);
    char resp[64];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"n\":%d}", total);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, resp);
}

// ===================== Portal cautivo (autenticación) =====================

static esp_err_t portal_cfg_handler(httpd_req_t *req) {
    static char resp[360];
    bool locked = (s_cfg && s_cfg->portal_pass[0] != '\0');
    uint32_t ip = get_req_ip(req);
    bool authed = tb_portal_is_ip_authed(ip);
    int rem_s = tb_wifi_get_ip_rem_s(ip);
    char url_e[192];
    tb_json_escape(s_cfg ? s_cfg->portal_url : "", url_e, sizeof(url_e));
    int n = snprintf(resp, sizeof(resp), "{\"url\":\"%s\",\"lock\":%s,\"authed\":%s,\"rem_s\":%d}",
                     url_e,
                     locked ? "true" : "false",
                     authed ? "true" : "false",
                     rem_s);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

static esp_err_t portal_auth_handler(httpd_req_t *req) {
    uint32_t ip = get_req_ip(req);
    uint32_t retry = 0;
    if (guard_locked(s_portal_guard, ip, &retry)) { send_locked(req, retry); return ESP_OK; }

    char body[192];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';

    char pass[32] = {0};
    char code[TB_VOUCHER_CODE_LEN + 1] = {0};
    char acc[4] = {0};
    tb_form_get_field(body, "pass", pass, sizeof(pass));
    tb_form_get_field(body, "code", code, sizeof(code));
    tb_form_get_field(body, "accept", acc, sizeof(acc));

    // Términos y condiciones: si están configurados, la aceptación es obligatoria
    if (s_brand.terms[0] && strcmp(acc, "1") != 0) {
        httpd_resp_set_type(req, "application/json");
        return httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"TERMS\"}");
    }

    // Horario comercial: fuera de horario no se autorizan nuevas sesiones
    if (!schedule_open()) {
        httpd_resp_set_type(req, "application/json");
        return httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"CLOSED\"}");
    }

    uint16_t vmin = 0;
    bool voucher = false;
    bool ok;
    if (code[0]) {
        voucher = tb_voucher_redeem(code, &vmin);
        ok = voucher;
    } else {
        ok = (!s_cfg || s_cfg->portal_pass[0] == '\0' || ct_eq(pass, s_cfg->portal_pass));
    }
    if (ok) {
        guard_ok(s_portal_guard, ip);
        tb_portal_mark_ip_authed(ip);
        if (voucher) {
            tb_wifi_start_ip_session_min(ip, vmin);
            tb_stats_add_voucher();
        } else {
            tb_wifi_start_ip_session(ip);
        }
        tb_stats_add_login();
        tb_led_test(140, 0, 180, 3000, false); // destello morado 3 s al aceptar en el portal
        uint8_t method = voucher ? 1 : ((s_cfg && s_cfg->portal_pass[0]) ? 0 : 2);
        tb_access_add(ip, method, voucher ? code : "");
        const uint8_t *b = (const uint8_t *)&ip;
        char ip_s[16], evd[88];
        snprintf(ip_s, sizeof(ip_s), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        if (voucher) {
            snprintf(evd, sizeof(evd), "IP %s · Código %s (%u min)", ip_s, code, (unsigned)vmin);
            tb_event_push(TB_EV_VOUCHER_USE, "Voucher canjeado", evd);
        } else {
            snprintf(evd, sizeof(evd), "IP %s · Método: %s", ip_s, method == 0 ? "Clave" : "Libre");
            tb_event_push(TB_EV_PORTAL_LOGIN, "Acceso al portal", evd);
        }
    } else {
        guard_fail(s_portal_guard, ip);
    }
    int rem_s = tb_wifi_get_ip_rem_s(ip);
    char resp[320];
    char url_e[192];
    tb_json_escape((ok && s_cfg) ? s_cfg->portal_url : "", url_e, sizeof(url_e));
    int n = snprintf(resp, sizeof(resp), "{\"ok\":%s,\"authed\":%s,\"url\":\"%s\",\"rem_s\":%d}",
                     ok ? "true" : "false",
                     ok ? "true" : "false",
                     url_e,
                     rem_s);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

static esp_err_t portal_logout_handler(httpd_req_t *req) {
    uint32_t ip = get_req_ip(req);
    tb_portal_unmark_ip_authed(ip);
    tb_wifi_stop_ip_session(ip);
    int rem_s = tb_wifi_get_ip_rem_s(ip);
    char resp[128];
    int n = snprintf(resp, sizeof(resp), "{\"ok\":true,\"authed\":false,\"rem_s\":%d}", rem_s);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, resp, n);
}

// ===================== Estado y administración =====================

static esp_err_t status_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    tb_net_status_t st;
    tb_wifi_repeater_get_status(&st);

    // Buffers estáticos: la tarea del servidor HTTP solo tiene 5 KB de pila
    static char ssid_e[200], ap_e[200], app_e[200], dns_e[100], mac_e[60], url_e[600], cf_e[600], up_e[600], site_e[120];
    static char resp[5000];
    tb_json_escape(st.connected_ssid, ssid_e, sizeof(ssid_e));
    tb_json_escape(s_cfg ? s_cfg->ap_ssid : "", ap_e, sizeof(ap_e));
    tb_json_escape(s_cfg ? s_cfg->ap_pass : "", app_e, sizeof(app_e));
    tb_json_escape(s_cfg ? s_cfg->dns_primary : "1.1.1.1", dns_e, sizeof(dns_e));
    tb_json_escape(s_cfg ? s_cfg->sta_mac : "", mac_e, sizeof(mac_e));
    tb_json_escape(s_cfg ? s_cfg->portal_url : "", url_e, sizeof(url_e));
    tb_json_escape(s_cfg ? s_cfg->cf_url : "", cf_e, sizeof(cf_e));
    tb_json_escape(s_features.site, site_e, sizeof(site_e));

    char up_url[128] = {0};
    tb_inet_state_t inet = tb_net_get_state(up_url, sizeof(up_url));
    tb_json_escape(up_url, up_e, sizeof(up_e));
    char gw_mac[18] = {0};
    tb_wifi_gateway_mac(gw_mac);
    int n = snprintf(resp, sizeof(resp),
        "{\"sta\":%s,\"napt\":%s,\"clients\":%u,\"ch\":%u,\"mode\":%u,"
        "\"sta_ip\":\"%s\",\"ssid\":\"%s\",\"ap_ssid\":\"%s\",\"ap_pass\":\"%s\","
        "\"dns\":\"%s\",\"sta_mac\":\"%s\",\"captive\":%u,\"hidden\":%u,\"tx\":%d,\"sess_min\":%u,\"portal_url\":\"%s\",\"cf_url\":\"%s\",\"cf_int\":%u,\"max_c\":%u,\"ap_ch\":%u,\"logins\":%u,\"adblock\":%u,\"blocked\":%u,\"site\":\"%s\",\"hour\":%d,\"oh\":%u,\"cl\":%u,\"tz\":%d,\"open\":%s,\"ver\":\"%s\",\"part\":\"%s\",\"inet\":%d,\"inet_url\":\"%s\","
        "\"bw\":%u,\"iso\":%u,\"leads\":%u,\"oa\":%u,\"pxm\":%u,\"pxp\":%u,\"gw_mac\":\"%s\",\"logo\":%u,\"ev_seq\":%u,\"social\":%u,\"no_video\":%u}",
        st.sta_connected ? "true" : "false",
        st.napt_active ? "true" : "false",
        st.ap_clients,
        st.channel,
        s_cfg ? s_cfg->mode : 0,
        st.sta_ip,
        ssid_e,
        ap_e,
        app_e,
        dns_e,
        mac_e,
        s_cfg ? s_cfg->captive_enabled : 1,
        s_cfg ? s_cfg->ap_hidden : 0,
        s_cfg ? (int)s_cfg->tx_pwr_qdbm : 80,
        s_cfg ? (unsigned)s_cfg->session_min : 0,
        url_e,
        cf_e,
        s_cfg ? s_cfg->cf_interval_s : 15,
        s_cfg ? s_cfg->ap_max_conn : 5,
        (unsigned)(s_cfg ? s_cfg->ap_channel : 6),
        (unsigned)tb_portal_auth_count(),
        (unsigned)(s_features.adblock ? 1 : 0),
        (unsigned)tb_captive_blocked_count(),
        site_e,
        local_hour(),
        (unsigned)s_features.open_h,
        (unsigned)s_features.close_h,
        (int)s_features.tz,
        schedule_open() ? "true" : "false",
        TB_FW_VERSION,
        esp_ota_get_running_partition()->label,
        (int)inet,
        up_e,
        (unsigned)s_features.bw_kbps,
        (unsigned)(s_features.isolate ? 1 : 0),
        (unsigned)(s_features.leads_on ? 1 : 0),
        (unsigned)(s_features.open_auto ? 1 : 0),
        (unsigned)s_features.proxy_mode,
        (unsigned)s_features.proxy_port,
        gw_mac,
        logo_exists() ? 1u : 0u,
        (unsigned)tb_event_seq(),
        (unsigned)s_features.social_mask,
        (unsigned)(s_features.no_video ? 1 : 0)
    );
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

static esp_err_t scan_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static char buf[1024];
    int n = tb_wifi_scan_json(buf, sizeof(buf));
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, n);
}

static esp_err_t profiles_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static char buf[1024];
    size_t pos = 0;
    buf[pos++] = '[';
    bool first = true;
    if (s_cfg) {
        tb_net_status_t st;
        tb_wifi_repeater_get_status(&st);
        for (int i = 0; i < TB_MAX_WIFI_PROFILES && pos + 160 < sizeof(buf); i++) {
            const tb_wifi_profile_t *p = &s_cfg->profiles[i];
            if (!p->used) continue;
            char ssid_e[200];
            tb_json_escape(p->ssid, ssid_e, sizeof(ssid_e));
            bool is_active = (st.connected_ssid[0] != '\0' && strcmp(st.connected_ssid, p->ssid) == 0);
            int n = snprintf(buf + pos, sizeof(buf) - pos,
                "%s{\"i\":%d,\"s\":\"%s\",\"p\":%u,\"a\":%u}",
                first ? "" : ",", i, ssid_e, (unsigned)p->priority,
                is_active ? 1u : 0u);
            if (n <= 0 || pos + (size_t)n >= sizeof(buf) - 2) break;
            pos += (size_t)n;
            first = false;
        }
    }
    buf[pos++] = ']';
    buf[pos] = '\0';
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, (ssize_t)pos);
}

static esp_err_t profile_act_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    if (!s_cfg) return httpd_resp_send_500(req);
    char body[128];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';

    char act[16] = {0};
    char idx_s[8] = {0};
    tb_form_get_field(body, "act", act, sizeof(act));
    tb_form_get_field(body, "idx", idx_s, sizeof(idx_s));
    int idx = atoi(idx_s);

    if (strcmp(act, "off") == 0) {
        tb_wifi_disconnect_sta();
        httpd_resp_set_type(req, "application/json");
        return httpd_resp_sendstr(req, "{\"ok\":true}");
    }

    if (idx >= 0 && idx < TB_MAX_WIFI_PROFILES && s_cfg->profiles[idx].used) {
        if (strcmp(act, "use") == 0) {
            s_cfg->active_profile = (uint8_t)idx;
            tb_config_save(s_cfg);
            tb_wifi_repeater_connect(s_cfg->profiles[idx].ssid, s_cfg->profiles[idx].pass);
        } else if (strcmp(act, "del") == 0) {
            bool was_active = (s_cfg->active_profile == idx);
            memset(&s_cfg->profiles[idx], 0, sizeof(tb_wifi_profile_t));
            if (was_active) {
                // El perfil borrado era el activo: elegir otro guardado para no quedar sin red
                int next = -1;
                for (int i = 0; i < TB_MAX_WIFI_PROFILES; i++) {
                    if (s_cfg->profiles[i].used && s_cfg->profiles[i].ssid[0]) { next = i; break; }
                }
                s_cfg->active_profile = (next >= 0) ? (uint8_t)next : 0;
                tb_config_save(s_cfg);
                if (next >= 0) tb_wifi_repeater_connect(s_cfg->profiles[next].ssid, s_cfg->profiles[next].pass);
            } else {
                tb_config_save(s_cfg);
            }
        }
    }
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t clients_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static char buf[1024];
    int n = tb_wifi_clients_json(buf, sizeof(buf));
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, n);
}

static esp_err_t kick_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[64];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char mac[20] = {0};
    tb_form_get_field(body, "mac", mac, sizeof(mac));
    bool ok = tb_wifi_kick_mac(mac);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, ok ? "{\"ok\":true}" : "{\"ok\":false}");
}

static esp_err_t probe_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char loc[128] = {0};
    tb_inet_state_t st = tb_net_probe_check(loc, sizeof(loc));
    char resp[320];
    char loc_e[200];
    tb_json_escape(loc, loc_e, sizeof(loc_e));
    int n = snprintf(resp, sizeof(resp), "{\"state\":%d,\"url\":\"%s\",\"ms\":%u}",
                     (int)st, loc_e, (unsigned)tb_net_last_ms());
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

// Reinicio diferido: da tiempo a que la respuesta HTTP llegue al cliente
static void tb_restart_cb(void *arg) {
    (void)arg;
    esp_restart();
}

static void tb_restart_soon(uint32_t delay_ms) {
    esp_timer_handle_t t = NULL;
    const esp_timer_create_args_t args = {
        .callback = tb_restart_cb,
        .name = "tb_rst",
    };
    if (esp_timer_create(&args, &t) == ESP_OK) {
        esp_timer_start_once(t, (uint64_t)delay_ms * 1000ULL);
    } else {
        esp_restart();
    }
}

static esp_err_t reboot_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    httpd_resp_set_type(req, "text/plain");
    httpd_resp_sendstr(req, "REBOOTING");
    tb_restart_soon(400);
    return ESP_OK;
}

// Restablecimiento de fábrica desde el panel: conserva las credenciales de provisión
static esp_err_t factory_reset_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(req, "{\"ok\":true,\"reboot\":true}");
    tb_restart_soon(900);
    tb_config_factory_reset();
    tb_storage_format();
    return ESP_OK;
}

// Marca blanca: nombre, mensaje, términos y botones del portal (público)
static esp_err_t brand_handler(httpd_req_t *req) {
    static char resp[3600];
    static char name_e[200], msg_e[400], terms_e[1000], title_e[200], icon_e[60], site_e[120];
    static char wa_e[80], ig_e[200], web_e[500], tt_e[200];
    tb_json_escape(s_brand.name, name_e, sizeof(name_e));
    tb_json_escape(s_brand.msg, msg_e, sizeof(msg_e));
    tb_json_escape(s_brand.terms, terms_e, sizeof(terms_e));
    tb_json_escape(s_brand.title, title_e, sizeof(title_e));
    tb_json_escape(s_brand.icon, icon_e, sizeof(icon_e));
    tb_json_escape(s_features.site, site_e, sizeof(site_e));
    tb_json_escape(s_brand.wa, wa_e, sizeof(wa_e));
    tb_json_escape(s_brand.ig, ig_e, sizeof(ig_e));
    tb_json_escape(s_brand.web, web_e, sizeof(web_e));
    tb_json_escape(s_brand.tt, tt_e, sizeof(tt_e));
    int n = snprintf(resp, sizeof(resp),
        "{\"name\":\"%s\",\"msg\":\"%s\",\"terms\":\"%s\",\"title\":\"%s\",\"icon\":\"%s\",\"accent\":\"%s\","
        "\"wa\":\"%s\",\"ig\":\"%s\",\"tt\":\"%s\",\"web\":\"%s\",\"logo\":%s,\"leads\":%s,"
        "\"site\":\"%s\",\"open\":%s,\"oh\":%u,\"ch\":%u}",
        name_e, msg_e, terms_e, title_e, icon_e, s_brand.accent,
        wa_e, ig_e, tt_e, web_e,
        logo_exists() ? "true" : "false",
        s_features.leads_on ? "true" : "false",
        site_e, schedule_open() ? "true" : "false",
        (unsigned)s_features.open_h, (unsigned)s_features.close_h);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

// Aprovisionamiento de fábrica: fija credenciales únicas (AP y admin) y reinicia.
// Con cadenas vacías se borran y vuelven los valores de la configuración.
static esp_err_t provision_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[256];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char ap[65] = {0}, adm[33] = {0};
    tb_form_get_field(body, "ap_psk", ap, sizeof(ap));
    tb_form_get_field(body, "adm_psk", adm, sizeof(adm));
    if (ap[0] && strlen(ap) < 8) return save_error(req, "AP_PASS_MIN8");
    if (adm[0] && strlen(adm) < 8) return save_error(req, "ADMIN_PASS_MIN8");
    if (tb_provision_set(ap, adm) != ESP_OK) return save_error(req, "NVS");
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(req, "{\"ok\":true,\"reboot\":true}");
    tb_restart_soon(800);
    return ESP_OK;
}

static esp_err_t ota_status_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static char msg_e[200], err_e[180], resp[460];
    tb_json_escape(tb_ota_check_msg(), msg_e, sizeof(msg_e));
    tb_json_escape(tb_ota_last_error(), err_e, sizeof(err_e));
    int n = snprintf(resp, sizeof(resp),
        "{\"ver\":\"%s\",\"part\":\"%s\",\"running\":%s,\"msg\":\"%s\",\"err\":\"%s\"}",
        TB_FW_VERSION, esp_ota_get_running_partition()->label,
        tb_ota_is_running() ? "true" : "false", msg_e, err_e);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

static esp_err_t ota_check_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    esp_err_t err = tb_ota_check_now();
    httpd_resp_set_type(req, "application/json");
    if (err == ESP_OK) return httpd_resp_sendstr(req, "{\"ok\":true}");
    if (err == ESP_ERR_INVALID_STATE) return httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"OTA_BUSY\"}");
    return httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"OTA_CHK\"}");
}

static esp_err_t catalog_handler(httpd_req_t *req) {
    tb_catalog_t c;
    tb_catalog_load(&c);
    static char buf[1600];
    int n = tb_catalog_json(&c, buf, sizeof(buf));
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, buf, clamp_len(n, sizeof(buf)));
}

static esp_err_t catalog_save_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[1024];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    tb_catalog_t c;
    memset(&c, 0, sizeof(c));
    char tmp[64];
    if (tb_form_get_field(body, "on", tmp, sizeof(tmp))) c.on = (uint8_t)(atoi(tmp) ? 1 : 0);
    if (tb_form_get_field(body, "title", tmp, sizeof(tmp))) tb_str_copy(c.title, sizeof(c.title), tmp);
    int count = 0;
    for (int i = 0; i < TB_MAX_CAT_ITEMS; i++) {
        char k[8], em[16] = {0}, nm[32] = {0}, pr[20] = {0}, tg[20] = {0};
        snprintf(k, sizeof(k), "n%d", i);
        tb_form_get_field(body, k, nm, sizeof(nm));
        if (!nm[0]) continue;
        snprintf(k, sizeof(k), "e%d", i);
        tb_form_get_field(body, k, em, sizeof(em));
        snprintf(k, sizeof(k), "p%d", i);
        tb_form_get_field(body, k, pr, sizeof(pr));
        snprintf(k, sizeof(k), "g%d", i);
        tb_form_get_field(body, k, tg, sizeof(tg));
        tb_str_copy(c.items[count].emoji, sizeof(c.items[count].emoji), em[0] ? em : "⭐");
        tb_str_copy(c.items[count].name, sizeof(c.items[count].name), nm);
        tb_str_copy(c.items[count].price, sizeof(c.items[count].price), pr);
        tb_str_copy(c.items[count].tag, sizeof(c.items[count].tag), tg);
        count++;
    }
    c.count = (uint8_t)count;
    if (!tb_catalog_save(&c)) return save_error(req, "NVS");
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t ota_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[256];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char url[160] = {0};
    tb_form_get_field(body, "url", url, sizeof(url));
    esp_err_t err = tb_ota_start(url);
    httpd_resp_set_type(req, "application/json");
    if (err == ESP_OK) return httpd_resp_sendstr(req, "{\"ok\":true,\"ota\":\"started\"}");
    if (err == ESP_ERR_INVALID_STATE) return httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"OTA_BUSY\"}");
    return httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"OTA_URL\"}");
}

// ---- Logo del negocio (subida binaria reescalada en el navegador) ----
// Se recibe por trozos y se escribe directo en /storage/logo.img: no hay buffer del tamaño máximo.
static esp_err_t logo_post_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    if (!tb_storage_ready()) return save_error(req, "NO_STORAGE");
    int total = (int)req->content_len;
    if (total < 12 || total > TB_LOGO_MAX) return save_error(req, "LOGO_SIZE");

    static char chunk[1024];
    int got = 0;
    while (got < total && got < 16) { // cabecera mínima para validar la firma
        int r = httpd_req_recv(req, chunk + got, 16 - got);
        if (r <= 0) {
            if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
            return save_error(req, "LOGO_READ");
        }
        got += r;
    }
    bool png = (chunk[0] == (char)0x89 && chunk[1] == 'P' && chunk[2] == 'N' && chunk[3] == 'G');
    bool jpg = ((unsigned char)chunk[0] == 0xFF && (unsigned char)chunk[1] == 0xD8 && (unsigned char)chunk[2] == 0xFF);
    if (!png && !jpg) return save_error(req, "LOGO_TYPE");

    FILE *fp = fopen(TB_LOGO_PATH, "wb");
    if (!fp) return save_error(req, "LOGO_WRITE");
    size_t w = fwrite(chunk, 1, (size_t)got, fp);
    while (got < total && w == (size_t)got) {
        int want = total - got;
        if (want > (int)sizeof(chunk)) want = (int)sizeof(chunk);
        int r = httpd_req_recv(req, chunk, want);
        if (r <= 0) {
            if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
            fclose(fp);
            remove(TB_LOGO_PATH);
            return save_error(req, "LOGO_READ");
        }
        w += fwrite(chunk, 1, (size_t)r, fp);
        got += r;
    }
    fclose(fp);
    if (w != (size_t)got) {
        remove(TB_LOGO_PATH);
        return save_error(req, "LOGO_WRITE");
    }
    char resp[64];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"bytes\":%d}", got);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, resp);
}

static esp_err_t logo_del_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    remove(TB_LOGO_PATH);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

// ---- Vouchers (códigos de acceso de un solo uso) ----
static void voucher_gen_code(char *out) {
    static const char cs[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    for (int i = 0; i < TB_VOUCHER_CODE_LEN; i++) out[i] = cs[esp_random() % (sizeof(cs) - 1)];
    out[TB_VOUCHER_CODE_LEN] = '\0';
}

static esp_err_t vouchers_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static tb_vouchers_t v;
    static char buf[8192];
    tb_vouchers_load(&v);
    size_t pos = 0;
    buf[pos++] = '[';
    for (int i = 0; i < v.count && pos + 72 < sizeof(buf); i++) {
        int n = snprintf(buf + pos, sizeof(buf) - pos, "%s{\"i\":%d,\"c\":\"%s\",\"m\":%u,\"u\":%u}",
                         i ? "," : "", i, v.items[i].code, v.items[i].minutes, v.items[i].used);
        if (n <= 0 || pos + (size_t)n >= sizeof(buf) - 2) break;
        pos += (size_t)n;
    }
    buf[pos++] = ']';
    buf[pos] = '\0';
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, (ssize_t)pos);
}

static esp_err_t voucher_gen_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[64];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char tmp[8] = {0};
    int minutes = tb_form_get_field(body, "min", tmp, sizeof(tmp)) ? atoi(tmp) : 0;
    if (minutes < 1 || minutes > 1440) return save_error(req, "VOUCHER_MIN");

    static tb_vouchers_t v;
    tb_vouchers_load(&v);
    if (v.count >= TB_MAX_VOUCHERS) return save_error(req, "VOUCHER_FULL");

    char code[TB_VOUCHER_CODE_LEN + 1];
    voucher_gen_code(code);
    for (int attempt = 0; attempt < 4; attempt++) {
        bool dup = false;
        for (int i = 0; i < v.count; i++) if (strcmp(v.items[i].code, code) == 0) dup = true;
        if (!dup) break;
        voucher_gen_code(code);
    }
    tb_str_copy(v.items[v.count].code, sizeof(v.items[v.count].code), code);
    v.items[v.count].minutes = (uint16_t)minutes;
    v.items[v.count].used = 0;
    v.count++;
    if (tb_vouchers_save(&v) != ESP_OK) return save_error(req, "NVS");

    char resp[80];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"code\":\"%s\",\"min\":%d}", code, minutes);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, resp);
}

// Genera varios códigos en lote (una sola escritura en NVS): ideal para imprimir tarjetas
static esp_err_t voucher_batch_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[64];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char mtmp[8] = {0}, ntmp[8] = {0};
    int minutes = tb_form_get_field(body, "min", mtmp, sizeof(mtmp)) ? atoi(mtmp) : 0;
    int want = tb_form_get_field(body, "n", ntmp, sizeof(ntmp)) ? atoi(ntmp) : 1;
    if (minutes < 1 || minutes > 1440) return save_error(req, "VOUCHER_MIN");
    if (want < 1) want = 1;
    if (want > TB_MAX_VOUCHERS) want = TB_MAX_VOUCHERS;

    static tb_vouchers_t v;
    static char codes[2400];
    tb_vouchers_load(&v);
    size_t cpos = 0;
    int added = 0;
    codes[0] = '\0';
    for (int k = 0; k < want && v.count < TB_MAX_VOUCHERS; k++) {
        char code[TB_VOUCHER_CODE_LEN + 1];
        bool dup = false;
        int attempt = 0;
        do {
            dup = false;
            voucher_gen_code(code);
            for (int i = 0; i < v.count; i++) {
                if (strcmp(v.items[i].code, code) == 0) { dup = true; break; }
            }
        } while (dup && ++attempt < 8);
        if (dup) continue;
        tb_str_copy(v.items[v.count].code, sizeof(v.items[v.count].code), code);
        v.items[v.count].minutes = (uint16_t)minutes;
        v.items[v.count].used = 0;
        v.count++;
        int w = snprintf(codes + cpos, sizeof(codes) - cpos, "%s\"%s\"", added ? "," : "", code);
        if (w <= 0 || cpos + (size_t)w >= sizeof(codes) - 16) break;
        cpos += (size_t)w;
        added++;
    }
    if (tb_vouchers_save(&v) != ESP_OK) return save_error(req, "NVS");
    static char resp[2600];
    int n = snprintf(resp, sizeof(resp), "{\"ok\":true,\"added\":%d,\"total\":%u,\"codes\":[%s]}",
                     added, (unsigned)v.count, codes);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

static esp_err_t voucher_del_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[32];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char tmp[8] = {0};
    tb_form_get_field(body, "idx", tmp, sizeof(tmp));
    int idx = atoi(tmp);
    static tb_vouchers_t v;
    tb_vouchers_load(&v);
    if (idx >= 0 && idx < v.count) {
        for (int i = idx; i < v.count - 1; i++) v.items[i] = v.items[i + 1];
        v.count--;
        tb_vouchers_save(&v);
    }
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t vouchers_clear_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static tb_vouchers_t v;
    memset(&v, 0, sizeof(v));
    tb_vouchers_save(&v);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

// ---- Leads (contactos captados en el portal) ----
static esp_err_t leads_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static char items[2400];
    static char resp[2600];
    tb_leads_json(items, sizeof(items), 30);
    int n = snprintf(resp, sizeof(resp), "{\"n\":%d,\"items\":%s}", tb_leads_count(), items);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

static esp_err_t leads_csv_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    httpd_resp_set_type(req, "text/csv; charset=utf-8");
    httpd_resp_set_hdr(req, "Content-Disposition", "attachment; filename=\"leads.csv\"");
    if (httpd_resp_sendstr_chunk(req, "fecha,nombre,whatsapp\n") != ESP_OK) return ESP_FAIL;
    int total = tb_leads_count();
    char line[112];
    for (int i = 0; i < total; i++) {
        uint32_t ts = 0;
        char name[24], phone[20];
        if (!tb_leads_get(i, &ts, name, sizeof(name), phone, sizeof(phone))) continue;
        if (ts > 1700000000U) {
            time_t t = (time_t)ts;
            struct tm tmv;
            localtime_r(&t, &tmv);
            snprintf(line, sizeof(line), "%04d-%02d-%02d %02d:%02d,%s,%s\n",
                     tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour, tmv.tm_min, name, phone);
        } else {
            snprintf(line, sizeof(line), "-,%s,%s\n", name, phone);
        }
        if (httpd_resp_send_chunk(req, line, (ssize_t)strlen(line)) != ESP_OK) return ESP_FAIL;
    }
    return httpd_resp_send_chunk(req, NULL, 0);
}

static esp_err_t lead_del_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    tb_leads_clear();
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

// ---- Contadores diarios + firewall ----
// Prueba de diagnóstico del LED RGB: r,g,b 0-255 y t segundos (1-60)
static esp_err_t led_test_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[96];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char tmp[12];
    int r = tb_form_get_field(body, "r", tmp, sizeof(tmp)) ? atoi(tmp) : 0;
    int g = tb_form_get_field(body, "g", tmp, sizeof(tmp)) ? atoi(tmp) : 0;
    int b = tb_form_get_field(body, "b", tmp, sizeof(tmp)) ? atoi(tmp) : 0;
    int t = tb_form_get_field(body, "t", tmp, sizeof(tmp)) ? atoi(tmp) : 5;
    int bl = tb_form_get_field(body, "bl", tmp, sizeof(tmp)) ? atoi(tmp) : 0;
    if (r < 0) { r = 0; }
    if (r > 255) { r = 255; }
    if (g < 0) { g = 0; }
    if (g > 255) { g = 255; }
    if (b < 0) { b = 0; }
    if (b > 255) { b = 255; }
    if (t < 1) { t = 1; }
    if (t > 60) { t = 60; }
    tb_led_test((uint8_t)r, (uint8_t)g, (uint8_t)b, (uint32_t)t * 1000, bl != 0);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

// ---- Cobro por PagoMóvil (solo muestra datos; el comprobante va por WhatsApp) ----
static esp_err_t pago_handler(httpd_req_t *req) {
    tb_pago_t p;
    tb_pago_load(&p);
    static char buf[896];
    int n = tb_pago_json(&p, buf, sizeof(buf));
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, clamp_len(n, sizeof(buf)));
}

static esp_err_t pago_save_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[768];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    tb_pago_t p;
    tb_pago_load(&p);
    char tmp[96];
    if (tb_form_get_field(body, "on", tmp, sizeof(tmp))) p.on = (uint8_t)(atoi(tmp) ? 1 : 0);
    if (tb_form_get_field(body, "phone", tmp, sizeof(tmp))) tb_str_copy(p.phone, sizeof(p.phone), tmp);
    if (tb_form_get_field(body, "id", tmp, sizeof(tmp))) tb_str_copy(p.id, sizeof(p.id), tmp);
    if (tb_form_get_field(body, "bank", tmp, sizeof(tmp))) tb_str_copy(p.bank, sizeof(p.bank), tmp);
    if (tb_form_get_field(body, "amount", tmp, sizeof(tmp))) tb_str_copy(p.amount, sizeof(p.amount), tmp);
    if (tb_form_get_field(body, "usd", tmp, sizeof(tmp))) tb_str_copy(p.usd, sizeof(p.usd), tmp);
    if (tb_form_get_field(body, "plan", tmp, sizeof(tmp))) tb_str_copy(p.plan, sizeof(p.plan), tmp);
    if (tb_form_get_field(body, "min", tmp, sizeof(tmp))) {
        int m = atoi(tmp);
        if (m < 1) m = 1;
        if (m > 1440) m = 1440;
        p.minutes = (uint16_t)m;
    }
    if (tb_form_get_field(body, "note", tmp, sizeof(tmp))) tb_str_copy(p.note, sizeof(p.note), tmp);
    if (!tb_pago_save(&p)) return save_error(req, "NVS");
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t pago_claim_handler(httpd_req_t *req) {
    uint32_t ip = get_req_ip(req);
    uint32_t retry = 0;
    if (guard_locked(s_portal_guard, ip, &retry)) { send_locked(req, retry); return ESP_OK; }
    char body[256];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char ref[24] = {0}, name[28] = {0}, phone[20] = {0};
    tb_form_get_field(body, "ref", ref, sizeof(ref));
    tb_form_get_field(body, "name", name, sizeof(name));
    tb_form_get_field(body, "phone", phone, sizeof(phone));
    if (strlen(ref) < 4) return save_error(req, "REF_SHORT");
    tb_pago_t pg;
    tb_pago_load(&pg);
    const uint8_t *b = (const uint8_t *)&ip;
    char ip_s[16], evd[128];
    snprintf(ip_s, sizeof(ip_s), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    snprintf(evd, sizeof(evd), "Ref %s · %s%s%s · IP %s",
             ref,
             name[0] ? name : (pg.plan[0] ? pg.plan : "Pago"),
             pg.amount[0] ? " · " : "",
             pg.amount[0] ? pg.amount : "",
             ip_s);
    uint32_t seq = tb_event_push(TB_EV_PAGO_CLAIM, "PagoMóvil reportado", evd);
    char resp[64];
    int n = snprintf(resp, sizeof(resp), "{\"ok\":true,\"seq\":%u}", (unsigned)seq);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

static esp_err_t events_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char q[64], val[20] = {0};
    uint32_t since = 0;
    if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK &&
        httpd_query_key_value(q, "since", val, sizeof(val)) == ESP_OK) {
        since = (uint32_t)strtoul(val, NULL, 10);
    }
    static char buf[4096];
    int n = tb_events_since_json(since, buf, sizeof(buf));
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, buf, clamp_len(n, sizeof(buf)));
}

static esp_err_t access_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static char buf[2200];
    int n = tb_access_json(buf, sizeof(buf), 20);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, clamp_len(n, sizeof(buf)));
}

static esp_err_t access_del_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    tb_access_clear();
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t stats_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    tb_stats_t st;
    tb_stats_snapshot(&st);
    uint32_t unauth = 0, lan = 0, iso = 0, bw = 0, tot = 0;
    tb_fw_counters(&unauth, &lan, &iso, &bw, &tot);
    static char resp[480];
    int n = snprintf(resp, sizeof(resp),
        "{\"day\":%u,\"logins\":%u,\"vouchers\":%u,\"dns\":%u,\"fw\":%u,\"leads\":%u,"
        "\"unauth\":%u,\"lan\":%u,\"iso\":%u,\"bw\":%u,\"auth_now\":%u,\"blocked_now\":%u,\"leads_n\":%d}",
        (unsigned)st.day, (unsigned)st.logins, (unsigned)st.vouchers,
        (unsigned)st.blocked_dns, (unsigned)st.blocked_fw, (unsigned)st.leads,
        (unsigned)unauth, (unsigned)lan, (unsigned)iso, (unsigned)bw,
        (unsigned)tb_portal_auth_count(), (unsigned)tb_captive_blocked_count(), tb_leads_count());
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, resp, clamp_len(n, sizeof(resp)));
}

// ---- Proxies (descarga, prueba, conexión manual/automática y autoprueba) ----
static esp_err_t proxy_status_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static char buf[900];
    int n = tb_proxy_status_json(buf, sizeof(buf));
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, clamp_len(n, sizeof(buf)));
}

static esp_err_t proxy_list_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char q[96];
    int off = 0, lim = 20;
    bool alive = false;
    if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK) {
        char v[16];
        if (httpd_query_key_value(q, "off", v, sizeof(v)) == ESP_OK) off = atoi(v);
        if (httpd_query_key_value(q, "lim", v, sizeof(v)) == ESP_OK) lim = atoi(v);
        if (httpd_query_key_value(q, "alive", v, sizeof(v)) == ESP_OK) alive = (atoi(v) != 0);
    }
    static char buf[4096];
    int n = tb_proxy_json(buf, sizeof(buf), off, lim, alive);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, clamp_len(n, sizeof(buf)));
}

static esp_err_t proxy_download_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[192];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char url[160] = {0};
    char cc[8] = {0};
    tb_form_get_field(body, "url", url, sizeof(url));
    tb_form_get_field(body, "cc", cc, sizeof(cc));
    if (!url[0]) return save_error(req, "PROXY_URL");
    if (!tb_proxy_download_start(url, cc)) return save_error(req, "PROXY_BUSY");
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true,\"op\":\"download\"}");
}

static esp_err_t proxy_test_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[48];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char tmp[12] = {0};
    int idx = tb_form_get_field(body, "idx", tmp, sizeof(tmp)) ? atoi(tmp) : -1;
    if (!tb_proxy_test_start(idx)) return save_error(req, "PROXY_BUSY");
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true,\"op\":\"test\"}");
}

static esp_err_t proxy_clear_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    tb_proxy_clear();
    s_features.proxy_mode = 0;
    s_features.proxy_sel = 0;
    tb_features_save(&s_features);
    tb_proxy_set_mode(0, 0);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t proxy_connect_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    char body[64];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    char mtmp[8] = {0}, stmp[12] = {0};
    int mode = tb_form_get_field(body, "mode", mtmp, sizeof(mtmp)) ? atoi(mtmp) : 0;
    int sel = tb_form_get_field(body, "sel", stmp, sizeof(stmp)) ? atoi(stmp) : 0;
    if (mode < 0 || mode > 2) return save_error(req, "PROXY_MODE");
    if (sel < 0 || sel > 65535) sel = 0;
    if (mode == 1 && (sel < 0 || sel >= tb_proxy_count())) return save_error(req, "PROXY_SEL");
    s_features.proxy_mode = (uint8_t)mode;
    s_features.proxy_sel = (uint16_t)sel;
    tb_features_save(&s_features);
    tb_proxy_set_mode((uint8_t)mode, (uint16_t)sel);
    char resp[80];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"mode\":%d,\"sel\":%d}", mode, sel);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, resp);
}

static esp_err_t proxy_selftest_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    if (!tb_proxy_selftest_start()) return save_error(req, "PROXY_BUSY");
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true,\"op\":\"selftest\"}");
}

// ===================== Guardar / copia de seguridad =====================

// Aplica un cuerpo x-www-form-urlencoded (lo usan guardar y restaurar copia)
static esp_err_t apply_config_body(httpd_req_t *req, const char *body) {
    if (!s_cfg) return httpd_resp_send_500(req);

    char tmp[96];
    char ssid[TB_SSID_MAX + 1] = {0};
    char pass[TB_PASS_MAX + 1] = {0};
    bool need_restart = false;

    if (tb_form_get_field(body, "mode", tmp, sizeof(tmp)) && tmp[0]) {
        int m = atoi(tmp);
        if (m >= 0 && m <= 3 && m != s_cfg->mode) {
            s_cfg->mode = (uint8_t)m;
            need_restart = true;
        }
    }
    if (tb_form_get_field(body, "captive", tmp, sizeof(tmp)) && tmp[0]) {
        uint8_t c = (uint8_t)(atoi(tmp) ? 1 : 0);
        if (c != s_cfg->captive_enabled) {
            s_cfg->captive_enabled = c;
            need_restart = true;
        }
    }
    if (tb_form_get_field(body, "ap_ssid", tmp, sizeof(tmp)) && tmp[0]) {
        tb_str_copy(s_cfg->ap_ssid, sizeof(s_cfg->ap_ssid), tmp);
        need_restart = true;
    }
    if (tb_form_get_field(body, "ap_pass", tmp, sizeof(tmp)) && tmp[0]) {
        if (strlen(tmp) < 8) return save_error(req, "AP_PASS_MIN8");
        tb_str_copy(s_cfg->ap_pass, sizeof(s_cfg->ap_pass), tmp);
        need_restart = true;
    }
    if (tb_form_get_field(body, "ap_open", tmp, sizeof(tmp))) {
        int open = atoi(tmp) ? 1 : 0;
        if (open && s_cfg->ap_pass[0]) {
            // Red abierta: se guarda la clave para poder restaurarla
            tb_ap_pass_backup(s_cfg->ap_pass);
            s_cfg->ap_pass[0] = '\0';
            need_restart = true;
        } else if (!open && !s_cfg->ap_pass[0]) {
            char saved[80];
            if (tb_ap_pass_restore(saved, sizeof(saved))) {
                tb_str_copy(s_cfg->ap_pass, sizeof(s_cfg->ap_pass), saved);
                need_restart = true;
            }
        }
    }
    if (tb_form_get_field(body, "max_c", tmp, sizeof(tmp)) && tmp[0]) {
        int mc = atoi(tmp);
        if (mc >= 1 && mc <= TB_MAX_CLIENTS) s_cfg->ap_max_conn = (uint8_t)mc;
    }
    if (tb_form_get_field(body, "hidden", tmp, sizeof(tmp)) && tmp[0]) {
        uint8_t h = (uint8_t)(atoi(tmp) ? 1 : 0);
        if (h != s_cfg->ap_hidden) {
            s_cfg->ap_hidden = h;
            need_restart = true;
        }
    }
    if (tb_form_get_field(body, "ap_ch", tmp, sizeof(tmp)) && tmp[0]) {
        int ch = atoi(tmp);
        if (ch >= 1 && ch <= 13 && ch != s_cfg->ap_channel) {
            s_cfg->ap_channel = (uint8_t)ch;
            need_restart = true;
        }
    }
    if (tb_form_get_field(body, "tx", tmp, sizeof(tmp)) && tmp[0]) {
        int tx = atoi(tmp);
        if (tx >= 8 && tx <= 80) {
            s_cfg->tx_pwr_qdbm = (int8_t)tx;
            need_restart = true;
        }
    }
    if (tb_form_get_field(body, "sess_min", tmp, sizeof(tmp)) && tmp[0]) {
        int sm = atoi(tmp);
        if (sm >= 0 && sm <= 1440) {
            s_cfg->session_min = (uint16_t)sm;
            tb_wifi_set_session_min((uint16_t)sm);
        }
    }
    if (tb_form_get_field(body, "dns", tmp, sizeof(tmp)) && tmp[0]) {
        struct in_addr dns_addr;
        if (!inet_aton(tmp, &dns_addr)) return save_error(req, "DNS_INVALID");
        tb_str_copy(s_cfg->dns_primary, sizeof(s_cfg->dns_primary), tmp);
    }
    if (tb_form_get_field(body, "sta_mac", tmp, sizeof(tmp))) {
        if (tmp[0] == '\0') {
            // Volver a la MAC de fábrica también exige reiniciar la radio:
            // si no, la MAC clonada seguiría activa hasta el próximo arranque.
            if (s_cfg->sta_mac[0] != '\0') {
                s_cfg->sta_mac[0] = '\0';
                need_restart = true;
            }
        } else {
            // Acepta AA:BB:CC:DD:EE:FF, aa-bb-cc-dd-ee-ff, aabb.ccdd.eeff o 12 hex seguidos
            char clean[13];
            int ci = 0;
            for (const char *q = tmp; *q && ci < 12; q++) {
                char ch = *q;
                bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
                if (hex) clean[ci++] = ch;
            }
            clean[ci] = '\0';
            unsigned int m[6];
            if (ci != 12 || sscanf(clean, "%2x%2x%2x%2x%2x%2x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
                return save_error(req, "MAC_INVALID");
            if (m[0] & 0x01) return save_error(req, "MAC_MULTICAST");
            if ((m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) == 0) return save_error(req, "MAC_INVALID");
            char mac_norm[18];
            snprintf(mac_norm, sizeof(mac_norm), "%02X:%02X:%02X:%02X:%02X:%02X",
                     m[0] & 0xFF, m[1] & 0xFF, m[2] & 0xFF, m[3] & 0xFF, m[4] & 0xFF, m[5] & 0xFF);
            if (strcmp(s_cfg->sta_mac, mac_norm) != 0) {
                tb_str_copy(s_cfg->sta_mac, sizeof(s_cfg->sta_mac), mac_norm);
                need_restart = true;
            }
        }
    }
    if (tb_form_get_field(body, "portal_url", tmp, sizeof(tmp))) {
        char norm[128];
        if (tmp[0] && strncmp(tmp, "http://", 7) != 0 && strncmp(tmp, "https://", 8) != 0)
            snprintf(norm, sizeof(norm), "https://%s", tmp);
        else
            tb_str_copy(norm, sizeof(norm), tmp);
        tb_str_copy(s_cfg->portal_url, sizeof(s_cfg->portal_url), norm);
    }
    if (tb_form_get_field(body, "portal_pass", tmp, sizeof(tmp))) {
        tb_str_copy(s_cfg->portal_pass, sizeof(s_cfg->portal_pass), tmp);
    }
    bool brand_changed = false;
    if (tb_form_get_field(body, "brand_name", tmp, sizeof(tmp))) {
        tb_str_copy(s_brand.name, sizeof(s_brand.name), tmp);
        brand_changed = true;
    }
    if (tb_form_get_field(body, "brand_msg", tmp, sizeof(tmp))) {
        tb_str_copy(s_brand.msg, sizeof(s_brand.msg), tmp);
        brand_changed = true;
    }
    char terms_buf[TB_BRAND_TERMS_MAX + 1] = {0};
    if (tb_form_get_field(body, "brand_terms", terms_buf, sizeof(terms_buf))) {
        tb_str_copy(s_brand.terms, sizeof(s_brand.terms), terms_buf);
        brand_changed = true;
    }
    if (tb_form_get_field(body, "brand_title", tmp, sizeof(tmp))) {
        tb_str_copy(s_brand.title, sizeof(s_brand.title), tmp);
        brand_changed = true;
    }
    if (tb_form_get_field(body, "brand_icon", tmp, sizeof(tmp))) {
        tb_str_copy(s_brand.icon, sizeof(s_brand.icon), tmp);
        brand_changed = true;
    }
    if (tb_form_get_field(body, "brand_accent", tmp, sizeof(tmp))) {
        bool hex = (strlen(tmp) == 7 && tmp[0] == '#');
        for (int i = 1; hex && i < 7; i++) {
            char c = tmp[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) hex = false;
        }
        if (hex) {
            tb_str_copy(s_brand.accent, sizeof(s_brand.accent), tmp);
            brand_changed = true;
        }
    }
    if (tb_form_get_field(body, "brand_wa", tmp, sizeof(tmp))) {
        char digits[20];
        size_t o = 0;
        for (const char *p = tmp; *p && o + 1 < sizeof(digits); p++) {
            if (*p >= '0' && *p <= '9') digits[o++] = *p;
        }
        digits[o] = '\0';
        tb_str_copy(s_brand.wa, sizeof(s_brand.wa), digits);
        brand_changed = true;
    }
    if (tb_form_get_field(body, "brand_ig", tmp, sizeof(tmp))) {
        const char *p = tmp;
        while (*p == '@') p++;
        tb_str_copy(s_brand.ig, sizeof(s_brand.ig), p);
        brand_changed = true;
    }
    if (tb_form_get_field(body, "brand_tt", tmp, sizeof(tmp))) {
        const char *p = tmp;
        while (*p == '@') p++;
        tb_str_copy(s_brand.tt, sizeof(s_brand.tt), p);
        brand_changed = true;
    }
    char web_buf[112];
    if (tb_form_get_field(body, "brand_web", web_buf, sizeof(web_buf))) {
        char norm[128];
        if (web_buf[0] && strncmp(web_buf, "http://", 7) != 0 && strncmp(web_buf, "https://", 8) != 0)
            snprintf(norm, sizeof(norm), "https://%s", web_buf);
        else
            tb_str_copy(norm, sizeof(norm), web_buf);
        tb_str_copy(s_brand.web, sizeof(s_brand.web), norm);
        brand_changed = true;
    }
    if (brand_changed) tb_brand_save(&s_brand);

    bool feat_changed = false;
    if (tb_form_get_field(body, "adblock", tmp, sizeof(tmp))) {
        uint8_t a = (uint8_t)(atoi(tmp) ? 1 : 0);
        if (a != s_features.adblock) {
            s_features.adblock = a;
            tb_captive_set_adblock(a != 0);
            feat_changed = true;
        }
    }
    if (tb_form_get_field(body, "social_mask", tmp, sizeof(tmp))) {
        uint8_t m = (uint8_t)(atoi(tmp) & 0xFF);
        if (m != s_features.social_mask) {
            s_features.social_mask = m;
            tb_captive_set_social_mask(m);
            feat_changed = true;
        }
    }
    if (tb_form_get_field(body, "no_video", tmp, sizeof(tmp))) {
        uint8_t nv = (uint8_t)(atoi(tmp) ? 1 : 0);
        if (nv != s_features.no_video) {
            s_features.no_video = nv;
            tb_captive_set_no_video(nv != 0);
            feat_changed = true;
        }
    }
    if (tb_form_get_field(body, "site", tmp, sizeof(tmp))) {
        tb_str_copy(s_features.site, sizeof(s_features.site), tmp);
        feat_changed = true;
    }
    if (tb_form_get_field(body, "open_h", tmp, sizeof(tmp)) && tmp[0]) {
        int oh = atoi(tmp);
        if (oh >= 0 && oh <= 23) { s_features.open_h = (uint8_t)oh; feat_changed = true; }
    }
    if (tb_form_get_field(body, "close_h", tmp, sizeof(tmp)) && tmp[0]) {
        int ch = atoi(tmp);
        if (ch >= 0 && ch <= 23) { s_features.close_h = (uint8_t)ch; feat_changed = true; }
    }
    if (tb_form_get_field(body, "tz", tmp, sizeof(tmp)) && tmp[0]) {
        int tz = atoi(tmp);
        if (tz >= -12 && tz <= 14) { s_features.tz = (int8_t)tz; feat_changed = true; }
    }
    if (tb_form_get_field(body, "bw", tmp, sizeof(tmp)) && tmp[0]) {
        int bw = atoi(tmp);
        if (bw >= 0 && bw <= 10000) { s_features.bw_kbps = (uint16_t)bw; feat_changed = true; }
    }
    if (tb_form_get_field(body, "isolate", tmp, sizeof(tmp))) {
        uint8_t iso = (uint8_t)(atoi(tmp) ? 1 : 0);
        if (iso != s_features.isolate) { s_features.isolate = iso; feat_changed = true; }
    }
    if (tb_form_get_field(body, "leads_on", tmp, sizeof(tmp))) {
        uint8_t l = (uint8_t)(atoi(tmp) ? 1 : 0);
        if (l != s_features.leads_on) { s_features.leads_on = l; feat_changed = true; }
    }
    if (tb_form_get_field(body, "open_auto", tmp, sizeof(tmp))) {
        uint8_t oa = (uint8_t)(atoi(tmp) ? 1 : 0);
        if (oa != s_features.open_auto) {
            s_features.open_auto = oa;
            feat_changed = true;
            tb_wifi_set_open_auto(oa != 0);
        }
    }
    if (tb_form_get_field(body, "proxy_mode", tmp, sizeof(tmp))) {
        int pm = atoi(tmp);
        if (pm >= 0 && pm <= 2) { s_features.proxy_mode = (uint8_t)pm; feat_changed = true; }
    }
    if (tb_form_get_field(body, "proxy_sel", tmp, sizeof(tmp)) && tmp[0]) {
        int ps = atoi(tmp);
        if (ps >= 0 && ps <= 65535) { s_features.proxy_sel = (uint16_t)ps; feat_changed = true; }
    }
    if (feat_changed) {
        tb_features_save(&s_features);
        apply_net_policy();
    }
    if (tb_form_get_field(body, "admin_pass", tmp, sizeof(tmp)) && tmp[0]) {
        if (strlen(tmp) < 8) return save_error(req, "ADMIN_PASS_MIN8");
        tb_str_copy(s_cfg->admin_pass, sizeof(s_cfg->admin_pass), tmp);
    }
    if (tb_form_get_field(body, "cf_url", tmp, sizeof(tmp))) {
        char norm[128];
        if (tmp[0] && strncmp(tmp, "http://", 7) != 0 && strncmp(tmp, "https://", 8) != 0)
            snprintf(norm, sizeof(norm), "https://%s", tmp);
        else
            tb_str_copy(norm, sizeof(norm), tmp);
        tb_str_copy(s_cfg->cf_url, sizeof(s_cfg->cf_url), norm);
        need_restart = true;
    }
    if (tb_form_get_field(body, "cf_token", tmp, sizeof(tmp)) && tmp[0]) {
        tb_str_copy(s_cfg->cf_token, sizeof(s_cfg->cf_token), tmp);
    }
    if (tb_form_get_field(body, "cf_int", tmp, sizeof(tmp)) && tmp[0]) {
        int iv = atoi(tmp);
        if (iv >= 5 && iv <= 3600) s_cfg->cf_interval_s = (uint16_t)iv;
    }
    if (tb_form_get_field(body, "ssid", ssid, sizeof(ssid)) && ssid[0]) {
        tb_form_get_field(body, "pass", pass, sizeof(pass));
        tb_config_add_profile(s_cfg, ssid, pass, 100);
        tb_config_save(s_cfg);
        // Si ya hay un reinicio pendiente (p. ej. cambio de MAC), no reconectar
        // ahora: el arranque aplicará el perfil nuevo desde NVS.
        if (!need_restart) tb_wifi_repeater_connect(ssid, pass);
    }

    esp_err_t serr = tb_config_save(s_cfg);
    if (serr != ESP_OK) {
        httpd_resp_set_type(req, "application/json");
        return httpd_resp_sendstr(req, "{\"ok\":false,\"err\":\"NVS\"}");
    }
    apply_net_policy();

    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(req, need_restart ? "{\"ok\":true,\"reboot\":true}" : "{\"ok\":true,\"reboot\":false}");

    if (need_restart) {
        tb_restart_soon(800);
    }
    return ESP_OK;
}

static esp_err_t save_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static char body[3072];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    return apply_config_body(req, body);
}

// ---- Copia de seguridad de la configuración (clonar tiendas) ----
// Se excluyen deliberadamente las claves (Wi-Fi, admin, portal, token): cada equipo conserva las suyas.
static void bk_add(char *b, size_t cap, size_t *pos, const char *key, const char *val) {
    if (!val) val = "";
    char enc[480];
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)val; *p && o + 4 < sizeof(enc); p++) {
        unsigned char c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            enc[o++] = (char)c;
        } else {
            o += (size_t)snprintf(enc + o, sizeof(enc) - o, "%%%02X", c);
        }
    }
    enc[o] = '\0';
    size_t kl = strlen(key);
    size_t need = kl + 1 + o + 2;
    if (*pos + need >= cap) return; // sin espacio: se omite el campo
    if (*pos) b[(*pos)++] = '&';
    memcpy(b + *pos, key, kl); *pos += kl;
    b[(*pos)++] = '=';
    memcpy(b + *pos, enc, o); *pos += o;
    b[*pos] = '\0';
}

static esp_err_t backup_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    if (!s_cfg) return httpd_resp_send_500(req);
    static char b[4096];
    size_t p = 0;
    b[0] = '\0';
    char num[24];
#define BK_NUM(k, v) do { snprintf(num, sizeof(num), "%d", (int)(v)); bk_add(b, sizeof(b), &p, (k), num); } while (0)
    BK_NUM("mode", s_cfg->mode);
    BK_NUM("captive", s_cfg->captive_enabled);
    bk_add(b, sizeof(b), &p, "ap_ssid", s_cfg->ap_ssid);
    BK_NUM("max_c", s_cfg->ap_max_conn);
    BK_NUM("hidden", s_cfg->ap_hidden);
    BK_NUM("ap_ch", s_cfg->ap_channel);
    BK_NUM("tx", s_cfg->tx_pwr_qdbm);
    BK_NUM("sess_min", s_cfg->session_min);
    bk_add(b, sizeof(b), &p, "dns", s_cfg->dns_primary);
    bk_add(b, sizeof(b), &p, "sta_mac", s_cfg->sta_mac);
    bk_add(b, sizeof(b), &p, "portal_url", s_cfg->portal_url);
    bk_add(b, sizeof(b), &p, "cf_url", s_cfg->cf_url);
    BK_NUM("cf_int", s_cfg->cf_interval_s);
    bk_add(b, sizeof(b), &p, "brand_name", s_brand.name);
    bk_add(b, sizeof(b), &p, "brand_msg", s_brand.msg);
    bk_add(b, sizeof(b), &p, "brand_title", s_brand.title);
    bk_add(b, sizeof(b), &p, "brand_icon", s_brand.icon);
    bk_add(b, sizeof(b), &p, "brand_accent", s_brand.accent);
    bk_add(b, sizeof(b), &p, "brand_terms", s_brand.terms);
    bk_add(b, sizeof(b), &p, "brand_wa", s_brand.wa);
    bk_add(b, sizeof(b), &p, "brand_ig", s_brand.ig);
    bk_add(b, sizeof(b), &p, "brand_tt", s_brand.tt);
    bk_add(b, sizeof(b), &p, "brand_web", s_brand.web);
    BK_NUM("adblock", s_features.adblock);
    BK_NUM("social_mask", s_features.social_mask);
    BK_NUM("no_video", s_features.no_video);
    bk_add(b, sizeof(b), &p, "site", s_features.site);
    BK_NUM("open_h", s_features.open_h);
    BK_NUM("close_h", s_features.close_h);
    BK_NUM("tz", s_features.tz);
    BK_NUM("bw", s_features.bw_kbps);
    BK_NUM("isolate", s_features.isolate);
    BK_NUM("leads_on", s_features.leads_on);
    BK_NUM("open_auto", s_features.open_auto);
    BK_NUM("proxy_mode", s_features.proxy_mode);
    BK_NUM("proxy_sel", s_features.proxy_sel);
#undef BK_NUM
    httpd_resp_set_type(req, "text/plain");
    return httpd_resp_send(req, b, (ssize_t)p);
}

static esp_err_t restore_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    static char body[4096];
    int rlen = httpd_req_recv(req, body, sizeof(body) - 1);
    if (rlen <= 0) return httpd_resp_send_500(req);
    body[rlen] = '\0';
    if (!strchr(body, '=')) return save_error(req, "BAD_BACKUP");
    return apply_config_body(req, body);
}

static esp_err_t kick_all_handler(httpd_req_t *req) {
    if (!check_admin_auth(req)) return ESP_OK;
    int n = tb_wifi_kick_all();
    char buf[48];
    snprintf(buf, sizeof(buf), "{\"ok\":true,\"kicked\":%d}", n);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, buf);
}

esp_err_t tb_web_server_start(tb_config_t *cfg) {
    s_cfg = cfg;
    tb_brand_load(&s_brand);
    tb_features_load(&s_features);
    tb_captive_set_adblock(s_features.adblock != 0);
    tb_captive_set_social_mask(s_features.social_mask);
    tb_captive_set_no_video(s_features.no_video != 0);
    apply_net_policy();

    httpd_handle_t server = NULL;
    httpd_config_t hcfg = HTTPD_DEFAULT_CONFIG();
    hcfg.max_uri_handlers = 72;
    hcfg.max_open_sockets = 6; // deja sockets libres para DNS y proxy local (lwIP: 16)
    hcfg.stack_size = 6144;
    hcfg.lru_purge_enable = true;

    esp_err_t err = httpd_start(&server, &hcfg);
    if (err != ESP_OK) return err;

    const httpd_uri_t uris[] = {
        { .uri = "/",                     .method = HTTP_GET,  .handler = captive_root_handler },
        { .uri = "/admin",                .method = HTTP_GET,  .handler = admin_handler },
        { .uri = "/api/brand",            .method = HTTP_GET,  .handler = brand_handler },
        { .uri = "/api/portal_cfg",       .method = HTTP_GET,  .handler = portal_cfg_handler },
        { .uri = "/api/portal_auth",      .method = HTTP_POST, .handler = portal_auth_handler },
        { .uri = "/api/portal_logout",    .method = HTTP_POST, .handler = portal_logout_handler },
        { .uri = "/api/status",           .method = HTTP_GET,  .handler = status_handler },
        { .uri = "/api/scan",             .method = HTTP_GET,  .handler = scan_handler },
        { .uri = "/api/profiles",         .method = HTTP_GET,  .handler = profiles_handler },
        { .uri = "/api/profile_act",      .method = HTTP_POST, .handler = profile_act_handler },
        { .uri = "/api/clients",          .method = HTTP_GET,  .handler = clients_handler },
        { .uri = "/api/kick",             .method = HTTP_POST, .handler = kick_handler },
        { .uri = "/api/probe",            .method = HTTP_GET,  .handler = probe_handler },
        { .uri = "/api/save",             .method = HTTP_POST, .handler = save_handler },
        { .uri = "/api/reboot",           .method = HTTP_POST, .handler = reboot_handler },
        { .uri = "/api/factory_reset",    .method = HTTP_POST, .handler = factory_reset_handler },
        { .uri = "/api/ota",              .method = HTTP_POST, .handler = ota_handler },
        { .uri = "/api/ota_status",       .method = HTTP_GET,  .handler = ota_status_handler },
        { .uri = "/api/ota_check",        .method = HTTP_POST, .handler = ota_check_handler },
        { .uri = "/api/catalog",          .method = HTTP_GET,  .handler = catalog_handler },
        { .uri = "/api/catalog_save",     .method = HTTP_POST, .handler = catalog_save_handler },
        { .uri = "/api/provision",        .method = HTTP_POST, .handler = provision_handler },
        { .uri = "/api/vouchers",         .method = HTTP_GET,  .handler = vouchers_handler },
        { .uri = "/api/voucher_gen",      .method = HTTP_POST, .handler = voucher_gen_handler },
        { .uri = "/api/voucher_batch",    .method = HTTP_POST, .handler = voucher_batch_handler },
        { .uri = "/api/voucher_del",      .method = HTTP_POST, .handler = voucher_del_handler },
        { .uri = "/api/vouchers_clear",   .method = HTTP_POST, .handler = vouchers_clear_handler },
        { .uri = "/api/leads",            .method = HTTP_GET,  .handler = leads_handler },
        { .uri = "/api/leads.csv",        .method = HTTP_GET,  .handler = leads_csv_handler },
        { .uri = "/api/lead",             .method = HTTP_POST, .handler = lead_post_handler },
        { .uri = "/api/lead_del",         .method = HTTP_POST, .handler = lead_del_handler },
        { .uri = "/api/stats",            .method = HTTP_GET,  .handler = stats_handler },
    { .uri = "/api/led_test",         .method = HTTP_POST, .handler = led_test_handler },
    { .uri = "/api/access",           .method = HTTP_GET,  .handler = access_handler },
    { .uri = "/api/access_del",       .method = HTTP_POST, .handler = access_del_handler },
    { .uri = "/api/pago",             .method = HTTP_GET,  .handler = pago_handler },
    { .uri = "/api/pago_save",        .method = HTTP_POST, .handler = pago_save_handler },
    { .uri = "/api/pago_claim",       .method = HTTP_POST, .handler = pago_claim_handler },
    { .uri = "/api/events",           .method = HTTP_GET,  .handler = events_handler },
        { .uri = "/api/logo",             .method = HTTP_POST, .handler = logo_post_handler },
        { .uri = "/api/logo_del",         .method = HTTP_POST, .handler = logo_del_handler },
        { .uri = "/logo.img",             .method = HTTP_GET,  .handler = logo_get_handler },
        { .uri = "/qr.js",                .method = HTTP_GET,  .handler = qr_js_handler },
        { .uri = "/proxy.pac",            .method = HTTP_GET,  .handler = proxy_pac_handler },
        { .uri = "/api/proxy_status",     .method = HTTP_GET,  .handler = proxy_status_handler },
        { .uri = "/api/proxy_list",       .method = HTTP_GET,  .handler = proxy_list_handler },
        { .uri = "/api/proxy_download",   .method = HTTP_POST, .handler = proxy_download_handler },
        { .uri = "/api/proxy_test",       .method = HTTP_POST, .handler = proxy_test_handler },
        { .uri = "/api/proxy_clear",      .method = HTTP_POST, .handler = proxy_clear_handler },
        { .uri = "/api/proxy_connect",    .method = HTTP_POST, .handler = proxy_connect_handler },
        { .uri = "/api/proxy_selftest",   .method = HTTP_POST, .handler = proxy_selftest_handler },
        { .uri = "/api/kick_all",         .method = HTTP_POST, .handler = kick_all_handler },
        { .uri = "/api/backup",           .method = HTTP_GET,  .handler = backup_handler },
        { .uri = "/api/restore",          .method = HTTP_POST, .handler = restore_handler },
        // Detección de Portal Cautivo (Android, iOS/macOS, Windows, Firefox)
        { .uri = "/generate_204",         .method = HTTP_GET,  .handler = redirect_handler },
        { .uri = "/gen_204",              .method = HTTP_GET,  .handler = redirect_handler },
        { .uri = "/hotspot-detect.html",  .method = HTTP_GET,  .handler = redirect_handler },
        { .uri = "/connecttest.txt",      .method = HTTP_GET,  .handler = redirect_handler },
        { .uri = "/ncsi.txt",             .method = HTTP_GET,  .handler = redirect_handler },
        { .uri = "/canonical.html",       .method = HTTP_GET,  .handler = redirect_handler },
        { .uri = "/success.txt",          .method = HTTP_GET,  .handler = redirect_handler },
    };

    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
        httpd_register_uri_handler(server, &uris[i]);
    }
    // Catch-all: cualquier ruta desconocida redirige al portal cautivo
    httpd_register_err_handler(server, HTTPD_404_NOT_FOUND, http_404_error_handler);
    return ESP_OK;
}
