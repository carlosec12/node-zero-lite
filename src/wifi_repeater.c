#include "wifi_repeater.h"
#include "captive_dns.h"
#include "events.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "mdns.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/netif.h"
#include "lwip/etharp.h"
#include "lwip/lwip_napt.h"
#include "dhcpserver/dhcpserver.h"
#include <string.h>
#include <stdio.h>

static const char *TAG = "tb_wifi";

static esp_netif_t *s_netif_ap  = NULL;
static esp_netif_t *s_netif_sta = NULL;
static tb_net_status_t s_status = {0};
static bool s_allow_sta = false;
static char s_dns_primary[16] = "1.1.1.1";
static volatile uint16_t s_session_min = 0;
static const tb_config_t *s_cfg_ref = NULL;
static uint8_t s_fail_count = 0;
static uint8_t s_try_idx = 0;
static volatile bool s_scanning = false;
static uint8_t s_mode = 0;

typedef struct {
    uint8_t  mac[6];
    uint32_t joined_s;
    uint32_t ip;      // IP autorizada en el portal (0 = desconocida)
    uint16_t lim_min; // 0 = usar el límite global
    uint8_t  used;
    uint8_t  authed;
} tb_client_sess_t;

static tb_client_sess_t s_sessions[TB_MAX_CLIENTS] = {0};

static inline uint32_t now_s(void) {
    return (uint32_t)(esp_timer_get_time() / 1000000ULL);
}

// IP asignada por DHCP a una MAC (0 si no se conoce)
static uint32_t get_ip_by_mac(const uint8_t *mac) {
    if (!s_netif_ap || !mac) return 0;
    esp_netif_pair_mac_ip_t pair = {0};
    memcpy(pair.mac, mac, 6);
    if (esp_netif_dhcps_get_clients_by_mac(s_netif_ap, 1, &pair) == ESP_OK) return pair.ip.addr;
    return 0;
}

static void sess_add(const uint8_t *mac) {
    for (int i = 0; i < TB_MAX_CLIENTS; i++) {
        if (s_sessions[i].used && memcmp(s_sessions[i].mac, mac, 6) == 0) {
            s_sessions[i].joined_s = 0;
            s_sessions[i].authed = 0;
            s_sessions[i].ip = 0;
            return;
        }
    }
    for (int i = 0; i < TB_MAX_CLIENTS; i++) {
        if (!s_sessions[i].used) {
            memcpy(s_sessions[i].mac, mac, 6);
            s_sessions[i].joined_s = 0;
            s_sessions[i].lim_min = 0;
            s_sessions[i].ip = 0;
            s_sessions[i].used = 1;
            s_sessions[i].authed = 0;
            return;
        }
    }
}

static void sess_remove(const uint8_t *mac) {
    for (int i = 0; i < TB_MAX_CLIENTS; i++) {
        if (s_sessions[i].used && memcmp(s_sessions[i].mac, mac, 6) == 0) {
            // Al desconectarse el cliente se revoca su autorización: al volver
            // tendrá que pasar de nuevo por el portal cautivo.
            if (s_sessions[i].ip) tb_portal_unmark_ip_authed(s_sessions[i].ip);
            s_sessions[i].used = 0;
            s_sessions[i].authed = 0;
            s_sessions[i].ip = 0;
            return;
        }
    }
}

static void session_watch_task(void *arg) {
    (void)arg;
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(10000));
        uint32_t cur = now_s();

        wifi_sta_list_t list = {0};
        bool list_ok = (esp_wifi_ap_get_sta_list(&list) == ESP_OK);

        for (int i = 0; i < TB_MAX_CLIENTS; i++) {
            if (!s_sessions[i].used || !s_sessions[i].authed) continue;
            uint16_t lim_min = s_sessions[i].lim_min ? s_sessions[i].lim_min : s_session_min;
            if (lim_min == 0) continue;
            uint32_t lim_s = (uint32_t)lim_min * 60U;
            if ((cur - s_sessions[i].joined_s) < lim_s) continue;
            // Buscar su AID y expulsarlo
            for (int j = 0; list_ok && j < list.num; j++) {
                if (memcmp(list.sta[j].mac, s_sessions[i].mac, 6) == 0) {
                    uint16_t aid = 0;
                    if (esp_wifi_ap_get_sta_aid(s_sessions[i].mac, &aid) == ESP_OK && aid > 0) {
                        uint32_t ip = get_ip_by_mac(s_sessions[i].mac);
                        esp_wifi_deauth_sta(aid);
                        // Solo se desautentica a este cliente, no a todos
                        if (ip) tb_portal_unmark_ip_authed(ip);
                        ESP_LOGW(TAG, "Cliente expulsado por tiempo límite (%u min)", lim_min);
                    }
                    break;
                }
            }
            s_sessions[i].used = 0;
            s_sessions[i].authed = 0;
            s_sessions[i].ip = 0;
        }
    }
}

void tb_wifi_set_session_min(uint16_t minutes) {
    s_session_min = minutes;
}

// Desconexión pedida por el usuario: se corta la STA y se vacía el SSID activo
// para que el gestor de eventos no vuelva a reconectar automáticamente.
void tb_wifi_disconnect_sta(void) {
    s_status.connected_ssid[0] = '\0';
    s_status.sta_connected = false;
    s_status.napt_active = false;
    s_status.sta_ip[0] = '\0';
    esp_wifi_disconnect();
}

// Failover por falta de Internet: rota al siguiente perfil guardado con auto_join != actual.
bool tb_wifi_failover_next(void) {
    if (!s_allow_sta || !s_cfg_ref) return false;
    for (int step = 1; step <= TB_MAX_WIFI_PROFILES; step++) {
        uint8_t cand = (uint8_t)((s_try_idx + step) % TB_MAX_WIFI_PROFILES);
        const tb_wifi_profile_t *p = &s_cfg_ref->profiles[cand];
        if (!p->used || !p->auto_join || !p->ssid[0]) continue;
        if (s_status.connected_ssid[0] && strcmp(p->ssid, s_status.connected_ssid) == 0) continue;
        s_try_idx = cand;
        s_fail_count = 0;
        char evd[64];
        snprintf(evd, sizeof(evd), "Sin Internet -> probando %s", p->ssid);
        tb_event_push(TB_EV_INET_DOWN, "Failover automático", evd);
        ESP_LOGW(TAG, "Failover sin Internet a perfil [%u]: %s", cand, p->ssid);
        tb_wifi_repeater_connect(p->ssid, p->pass);
        return true;
    }
    return false;
}

static volatile bool s_open_auto = false;

void tb_wifi_set_open_auto(bool on) { s_open_auto = on; }

// Redes abiertas: si está activado y no hay enlace, escanea y se conecta a la más fuerte.
// Con clientes en el AP se espacia a 5 minutos para no interrumpirles con el escaneo.
static void open_auto_task(void *arg) {
    (void)arg;
    static wifi_ap_record_t recs[16];
    uint32_t tick = 0;
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(60000));
        tick++;
        if (!s_open_auto || !s_allow_sta || s_status.sta_connected) continue;
        if (s_status.ap_clients > 0 && (tick % 5) != 0) continue;
        wifi_scan_config_t sc = {0};
        sc.show_hidden = false;
        if (esp_wifi_scan_start(&sc, true) != ESP_OK) continue;
        uint16_t n = 0;
        esp_wifi_scan_get_ap_num(&n);
        if (n == 0) continue;
        if (n > 16) n = 16;
        if (esp_wifi_scan_get_ap_records(&n, recs) != ESP_OK) continue;
        int best = -1;
        for (int i = 0; i < n; i++) {
            if (recs[i].authmode != WIFI_AUTH_OPEN || recs[i].ssid[0] == '\0') continue;
            if (best < 0 || recs[i].rssi > recs[best].rssi) best = i;
        }
        if (best < 0) continue;
        wifi_config_t wc;
        memset(&wc, 0, sizeof(wc));
        strncpy((char *)wc.sta.ssid, (char *)recs[best].ssid, sizeof(wc.sta.ssid) - 1);
        wc.sta.threshold.authmode = WIFI_AUTH_OPEN;
        snprintf(s_status.connected_ssid, sizeof(s_status.connected_ssid), "%s", (char *)recs[best].ssid);
        if (esp_wifi_set_config(WIFI_IF_STA, &wc) == ESP_OK && esp_wifi_connect() == ESP_OK) {
            ESP_LOGW(TAG, "Red abierta: conectando a %s (%d dBm)", (char *)recs[best].ssid, recs[best].rssi);
        }
    }
}

// Expulsa a todos los clientes del AP (cierre de negocio, cambio de clave, etc.)
int tb_wifi_kick_all(void) {
    wifi_sta_list_t list = {0};
    if (esp_wifi_ap_get_sta_list(&list) != ESP_OK) return 0;
    int n = 0;
    for (int i = 0; i < list.num; i++) {
        uint16_t aid = 0;
        if (esp_wifi_ap_get_sta_aid(list.sta[i].mac, &aid) == ESP_OK && aid > 0) {
            uint32_t ip = get_ip_by_mac(list.sta[i].mac);
            esp_wifi_deauth_sta(aid);
            sess_remove(list.sta[i].mac);
            if (ip) {
                tb_portal_unmark_ip_authed(ip);
                tb_wifi_stop_ip_session(ip);
            }
            n++;
        }
    }
    return n;
}

bool tb_wifi_kick_mac(const char *mac_str) {
    if (!mac_str || mac_str[0] == '\0') return false;
    unsigned int m[6];
    if (sscanf(mac_str, "%x:%x:%x:%x:%x:%x",
               &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) return false;
    uint8_t mac[6] = { (uint8_t)m[0], (uint8_t)m[1], (uint8_t)m[2],
                       (uint8_t)m[3], (uint8_t)m[4], (uint8_t)m[5] };
    uint16_t aid = 0;
    if (esp_wifi_ap_get_sta_aid(mac, &aid) == ESP_OK && aid > 0) {
        uint32_t ip = get_ip_by_mac(mac);
        esp_wifi_deauth_sta(aid);
        sess_remove(mac);
        if (ip) {
            tb_portal_unmark_ip_authed(ip);
            tb_wifi_stop_ip_session(ip);
        }
        tb_event_push(TB_EV_CLIENT_KICK, "Cliente expulsado", mac_str);
        return true;
    }
    return false;
}

static void set_ap_dns(const char *dns_ip_str) {
    if (!s_netif_ap || !dns_ip_str || dns_ip_str[0] == '\0') return;
    esp_netif_dns_info_t dns = {0};
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    if (inet_aton(dns_ip_str, &dns.ip.u_addr.ip4)) {
        esp_netif_dhcps_stop(s_netif_ap);
        esp_netif_set_dns_info(s_netif_ap, ESP_NETIF_DNS_MAIN, &dns);
        uint8_t offer_dns = 1;
        esp_netif_dhcps_option(s_netif_ap, ESP_NETIF_OP_SET,
                               ESP_NETIF_DOMAIN_NAME_SERVER, &offer_dns, sizeof(offer_dns));
        esp_netif_dhcps_start(s_netif_ap);
    }
}

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data) {
    if (base == WIFI_EVENT) {
        switch (id) {
            case WIFI_EVENT_STA_START:
                if (s_allow_sta && s_status.connected_ssid[0] != '\0') {
                    esp_wifi_connect();
                }
                break;
            case WIFI_EVENT_STA_CONNECTED: {
                wifi_event_sta_connected_t *ev = (wifi_event_sta_connected_t *)data;
                if (ev->channel > 0) {
                    if (s_status.channel != ev->channel) {
                        ESP_LOGW(TAG, "STA conectado en canal %u (AP sigue al STA de %u -> %u)",
                                 ev->channel, s_status.channel, ev->channel);
                    }
                    s_status.channel = ev->channel;
                }
                break;
            }
            case WIFI_EVENT_HOME_CHANNEL_CHANGE: {
                wifi_event_home_channel_change_t *ev = (wifi_event_home_channel_change_t *)data;
                ESP_LOGW(TAG, "Cambio dinámico de canal: %u -> %u (revalidando NAPT)",
                         ev->old_chan, ev->new_chan);
                if (ev->new_chan > 0) s_status.channel = ev->new_chan;
                if (s_netif_ap && s_status.sta_connected) {
                    if (esp_netif_napt_enable(s_netif_ap) == ESP_OK) {
                        s_status.napt_active = true;
                    }
                }
                char dmsg[48];
                snprintf(dmsg, sizeof(dmsg), "Canal %u -> %u (NAPT activo)", ev->old_chan, ev->new_chan);
                tb_event_push(TB_EV_CHANNEL_CHG, "Cambio de canal Wi-Fi", dmsg);
                break;
            }
            case WIFI_EVENT_STA_DISCONNECTED:
                s_status.sta_connected = false;
                s_status.napt_active = false;
                s_status.sta_ip[0] = '\0';
                if (s_allow_sta && !s_scanning && s_status.connected_ssid[0] != '\0') {
                    s_fail_count++;
                    if (s_fail_count >= 3 && s_cfg_ref) {
                        s_fail_count = 0;
                        // Rotar al siguiente perfil guardado con auto_join
                        for (int step = 1; step <= TB_MAX_WIFI_PROFILES; step++) {
                            uint8_t cand = (uint8_t)((s_try_idx + step) % TB_MAX_WIFI_PROFILES);
                            const tb_wifi_profile_t *p = &s_cfg_ref->profiles[cand];
                            if (p->used && p->auto_join && p->ssid[0]) {
                                s_try_idx = cand;
                                wifi_config_t next_cfg = {0};
                                next_cfg.sta.channel = 0; // escanear todos los canales (si el router cambió)
                                strncpy((char *)next_cfg.sta.ssid, p->ssid, sizeof(next_cfg.sta.ssid) - 1);
                                strncpy((char *)next_cfg.sta.password, p->pass, sizeof(next_cfg.sta.password) - 1);
                                snprintf(s_status.connected_ssid, sizeof(s_status.connected_ssid), "%s", p->ssid);
                                esp_wifi_set_config(WIFI_IF_STA, &next_cfg);
                                ESP_LOGW(TAG, "Failover automático a perfil [%u]: %s", cand, p->ssid);
                                break;
                            }
                        }
                    }
                    esp_wifi_connect();
                }
                break;
            case WIFI_EVENT_AP_STACONNECTED: {
                wifi_event_ap_staconnected_t *ev = (wifi_event_ap_staconnected_t *)data;
                s_status.ap_clients++;
                sess_add(ev->mac);
                char dmsg[64];
                snprintf(dmsg, sizeof(dmsg), "MAC %02X:%02X:%02X:%02X:%02X:%02X · Total: %u",
                         ev->mac[0], ev->mac[1], ev->mac[2], ev->mac[3], ev->mac[4], ev->mac[5],
                         (unsigned)s_status.ap_clients);
                tb_event_push(TB_EV_CLIENT_JOIN, "Nuevo dispositivo conectado", dmsg);
                break;
            }
            case WIFI_EVENT_AP_STADISCONNECTED: {
                wifi_event_ap_stadisconnected_t *ev = (wifi_event_ap_stadisconnected_t *)data;
                if (s_status.ap_clients > 0) s_status.ap_clients--;
                sess_remove(ev->mac);
                break;
            }
            default:
                break;
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)data;
        snprintf(s_status.sta_ip, sizeof(s_status.sta_ip), IPSTR, IP2STR(&ev->ip_info.ip));
        s_status.sta_connected = true;
        s_fail_count = 0;

        // Fijar STA como interfaz de salida por defecto y habilitar NAPT oficial en SoftAP
        if (s_netif_sta) {
            esp_netif_set_default_netif(s_netif_sta);
        }
        if (s_netif_ap) {
            if (esp_netif_napt_enable(s_netif_ap) == ESP_OK) {
                s_status.napt_active = true;
            }
            tb_captive_set_upstream_dns(s_dns_primary);
            if (!s_cfg_ref || !s_cfg_ref->captive_enabled || s_cfg_ref->mode == TB_MODE_PURE_REPEATER) {
                set_ap_dns(s_dns_primary);
            } else {
                set_ap_dns("192.168.4.1");
            }
        }

        uint8_t primary = 0;
        wifi_second_chan_t second = WIFI_SECOND_CHAN_NONE;
        if (esp_wifi_get_channel(&primary, &second) == ESP_OK) {
            if (primary != s_status.channel) {
                // Radio única: si el router cambia de canal, el STA se mueve con él
                // y el SoftAP se ajusta solo al canal del STA (ESP-IDF).
                ESP_LOGW(TAG, "Canal cambiado %u -> %u: el AP sigue al STA (radio única)",
                         s_status.channel, primary);
            }
            s_status.channel = primary;
        }
        ESP_LOGW(TAG, "STA IP: %s | Canal: %u | NAPT: %d", s_status.sta_ip, s_status.channel, s_status.napt_active);
    }
}

esp_err_t tb_wifi_repeater_start(const tb_config_t *cfg) {
    if (!cfg) return ESP_ERR_INVALID_ARG;

    memset(&s_status, 0, sizeof(s_status));
    strncpy(s_status.ap_ip, "192.168.4.1", sizeof(s_status.ap_ip) - 1);
    snprintf(s_dns_primary, sizeof(s_dns_primary), "%s", cfg->dns_primary);
    s_status.channel = cfg->ap_channel ? cfg->ap_channel : 6;
    s_mode = cfg->mode;
    s_allow_sta = (cfg->mode != TB_MODE_CAPTIVE_ONLY);
    s_cfg_ref = cfg;
    s_try_idx = cfg->active_profile;
    s_fail_count = 0;

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    s_netif_ap  = esp_netif_create_default_wifi_ap();
    s_netif_sta = s_allow_sta ? esp_netif_create_default_wifi_sta() : NULL;

    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init_cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL));

    // Configurar SoftAP (forzado a 11b/g/n 20 MHz para máxima compatibilidad)
    wifi_config_t ap_cfg = {0};
    strncpy((char *)ap_cfg.ap.ssid, cfg->ap_ssid, sizeof(ap_cfg.ap.ssid) - 1);
    ap_cfg.ap.ssid_len = strlen((char *)ap_cfg.ap.ssid);
    strncpy((char *)ap_cfg.ap.password, cfg->ap_pass, sizeof(ap_cfg.ap.password) - 1);
    ap_cfg.ap.channel = s_status.channel;
    ap_cfg.ap.max_connection = cfg->ap_max_conn ? cfg->ap_max_conn : 4;
    ap_cfg.ap.ssid_hidden = cfg->ap_hidden ? 1 : 0;
    ap_cfg.ap.authmode = (strlen(cfg->ap_pass) >= 8) ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;

    ESP_ERROR_CHECK(esp_wifi_set_mode(s_allow_sta ? WIFI_MODE_APSTA : WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg));
    ESP_ERROR_CHECK(esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW20));

    // Clonar MAC en interfaz STA si se configuró (antes de esp_wifi_start).
    // El AP conserva siempre su MAC propia: aunque la clonada sea mala, el panel
    // sigue accesible en 192.168.4.1 y se puede restaurar la de fábrica.
    if (s_allow_sta && cfg->sta_mac[0] != '\0') {
        unsigned int m[6];
        if (sscanf(cfg->sta_mac, "%x:%x:%x:%x:%x:%x",
                   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6) {
            uint8_t mac[6] = {
                (uint8_t)(m[0] & 0xFE), // Asegurar bit unicast
                (uint8_t)m[1], (uint8_t)m[2],
                (uint8_t)m[3], (uint8_t)m[4], (uint8_t)m[5]
            };
            uint8_t ap_mac[6] = {0};
            esp_wifi_get_mac(WIFI_IF_AP, ap_mac);
            if ((mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0) {
                ESP_LOGE(TAG, "MAC clonada inválida (todo cero): se usa la de fábrica");
            } else if (memcmp(mac, ap_mac, 6) == 0) {
                // ESP-IDF exige que STA y AP tengan MAC distintas.
                ESP_LOGE(TAG, "MAC clonada igual a la del AP: se usa la de fábrica");
            } else {
                esp_err_t merr = esp_wifi_set_mac(WIFI_IF_STA, mac);
                if (merr == ESP_OK) {
                    ESP_LOGW(TAG, "MAC STA clonada: %02X:%02X:%02X:%02X:%02X:%02X",
                             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                } else {
                    ESP_LOGE(TAG, "No se pudo clonar la MAC STA: %s", esp_err_to_name(merr));
                }
            }
        }
    }

    if (s_allow_sta && cfg->active_profile < TB_MAX_WIFI_PROFILES && cfg->profiles[cfg->active_profile].used) {
        const tb_wifi_profile_t *p = &cfg->profiles[cfg->active_profile];
        wifi_config_t sta_cfg = {0};
        strncpy((char *)sta_cfg.sta.ssid, p->ssid, sizeof(sta_cfg.sta.ssid) - 1);
        strncpy((char *)sta_cfg.sta.password, p->pass, sizeof(sta_cfg.sta.password) - 1);
        snprintf(s_status.connected_ssid, sizeof(s_status.connected_ssid), "%s", p->ssid);
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg));
    }

    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE)); // Mínima latencia para repetidor
    if (mdns_init() == ESP_OK) {
        mdns_hostname_set("s3");
        mdns_instance_name_set("Node-Zero Lite");
    }
    if (cfg->tx_pwr_qdbm >= 8 && cfg->tx_pwr_qdbm <= 80) {
        esp_err_t terr = esp_wifi_set_max_tx_power(cfg->tx_pwr_qdbm);
        int8_t got = 0;
        if (esp_wifi_get_max_tx_power(&got) == ESP_OK) {
            ESP_LOGW(TAG, "Potencia TX: pedida=%d real=%d (%s)", cfg->tx_pwr_qdbm, got, esp_err_to_name(terr));
        }
    }
    s_session_min = cfg->session_min;
    xTaskCreate(session_watch_task, "tb_sess", 2048, NULL, 2, NULL);
    xTaskCreate(open_auto_task, "tb_open", 4096, NULL, 1, NULL);
    return ESP_OK;
}

esp_err_t tb_wifi_repeater_connect(const char *ssid, const char *pass) {
    if (!s_allow_sta || !ssid || ssid[0] == '\0') return ESP_ERR_INVALID_STATE;
    wifi_config_t sta_cfg = {0};
    strncpy((char *)sta_cfg.sta.ssid, ssid, sizeof(sta_cfg.sta.ssid) - 1);
    if (pass) strncpy((char *)sta_cfg.sta.password, pass, sizeof(sta_cfg.sta.password) - 1);
    snprintf(s_status.connected_ssid, sizeof(s_status.connected_ssid), "%s", ssid);

    esp_wifi_disconnect();
    esp_err_t err = esp_wifi_set_config(WIFI_IF_STA, &sta_cfg);
    if (err == ESP_OK) {
        err = esp_wifi_connect();
    }
    return err;
}

void tb_wifi_repeater_get_status(tb_net_status_t *out) {
    if (s_status.sta_connected) {
        uint8_t primary = 0;
        wifi_second_chan_t second = WIFI_SECOND_CHAN_NONE;
        if (esp_wifi_get_channel(&primary, &second) == ESP_OK && primary > 0) {
            s_status.channel = primary;
        }
    }
    if (out) *out = s_status;
}

void *tb_wifi_ap_impl(void) {
    return s_netif_ap ? esp_netif_get_netif_impl(s_netif_ap) : NULL;
}

uint8_t tb_wifi_get_mode(void) { return s_mode; }

// MAC del router de la red superior (entrada ARP del gateway). Devuelve false si no se conoce.
bool tb_wifi_gateway_mac(char out[18]) {
    if (!out) return false;
    out[0] = '\0';
    if (!s_netif_sta) return false;
    struct netif *nif = (struct netif *)esp_netif_get_netif_impl(s_netif_sta);
    if (!nif || !netif_is_up(nif)) return false;
    const ip4_addr_t *gw = netif_ip4_gw(nif);
    if (!gw || ip4_addr_isany_val(*gw)) return false;
    struct eth_addr *eth = NULL;
    const ip4_addr_t *ipret = NULL;
    if (etharp_find_addr(nif, gw, &eth, &ipret) < 0 || !eth) return false;
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             eth->addr[0], eth->addr[1], eth->addr[2], eth->addr[3], eth->addr[4], eth->addr[5]);
    return true;
}

// ¿Hay alguna red guardada? (para el estado del LED: blanco parpadeante = nada configurado)
bool tb_wifi_has_profiles(void) {
    if (!s_cfg_ref) return false;
    for (int i = 0; i < TB_MAX_WIFI_PROFILES; i++) {
        if (s_cfg_ref->profiles[i].used && s_cfg_ref->profiles[i].ssid[0]) return true;
    }
    return false;
}

int tb_wifi_scan_json(char *out, size_t out_len) {
    if (!out || out_len < 4) return 0;
    wifi_scan_config_t sc = {
        .ssid = NULL,
        .bssid = NULL,
        .channel = 0,
        .show_hidden = false,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
    };

    s_scanning = true;
    esp_err_t err = esp_wifi_scan_start(&sc, true);
    if (err == ESP_ERR_WIFI_STATE) {
        // STA estaba conectando; pausar intento para liberar la radio y escanear
        esp_wifi_disconnect();
        vTaskDelay(pdMS_TO_TICKS(80));
        err = esp_wifi_scan_start(&sc, true);
    }
    s_scanning = false;

    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Scan error: 0x%x", err);
        return snprintf(out, out_len, "[]");
    }

    uint16_t count = 12;
    wifi_ap_record_t recs[12];
    if (esp_wifi_scan_get_ap_records(&count, recs) != ESP_OK) {
        return snprintf(out, out_len, "[]");
    }

    // Reanudar conexión si había una red configurada y no estaba conectada
    if (s_allow_sta && !s_status.sta_connected && s_status.connected_ssid[0] != '\0') {
        esp_wifi_connect();
    }

    size_t pos = 0;
    out[pos++] = '[';
    for (uint16_t i = 0; i < count && pos + 96 < out_len; i++) {
        char safe_ssid[TB_SSID_MAX + 1];
        size_t k = 0;
        for (size_t j = 0; j < TB_SSID_MAX && recs[i].ssid[j]; j++) {
            char c = (char)recs[i].ssid[j];
            if (c == '\"' || c == '\\' || (uint8_t)c < 0x20) continue;
            safe_ssid[k++] = c;
        }
        safe_ssid[k] = '\0';
        if (k == 0) continue;

        int n = snprintf(out + pos, out_len - pos,
            "%s{\"s\":\"%s\",\"r\":%d,\"c\":%u,\"o\":%u}",
            (pos > 1) ? "," : "",
            safe_ssid,
            (int)recs[i].rssi,
            (unsigned)recs[i].primary,
            (recs[i].authmode == WIFI_AUTH_OPEN) ? 1u : 0u
        );
        if (n <= 0 || pos + (size_t)n >= out_len - 2) break;
        pos += (size_t)n;
    }
    out[pos++] = ']';
    out[pos] = '\0';
    return (int)pos;
}

int tb_wifi_clients_json(char *out, size_t out_len) {
    if (!out || out_len < 4) return 0;
    wifi_sta_list_t list = {0};
    if (esp_wifi_ap_get_sta_list(&list) != ESP_OK) {
        return snprintf(out, out_len, "[]");
    }
    size_t pos = 0;
    out[pos++] = '[';
    for (int i = 0; i < list.num && pos + 80 < out_len; i++) {
        const uint8_t *m = list.sta[i].mac;
        uint32_t ip = get_ip_by_mac(m);
        char ip_s[16] = "";
        if (ip) {
            esp_ip4_addr_t a = { .addr = ip };
            snprintf(ip_s, sizeof(ip_s), IPSTR, IP2STR(&a));
        }
        int n = snprintf(out + pos, out_len - pos,
            "%s{\"m\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"r\":%d,\"ip\":\"%s\"}",
            (i > 0) ? "," : "",
            m[0], m[1], m[2], m[3], m[4], m[5],
            (int)list.sta[i].rssi,
            ip_s
        );
        if (n <= 0 || pos + (size_t)n >= out_len - 2) break;
        pos += (size_t)n;
    }
    out[pos++] = ']';
    out[pos] = '\0';
    return (int)pos;
}

static int find_sess_idx_by_ip(uint32_t ip_addr) {
    if (ip_addr == 0 || !s_netif_ap) return -1;
    esp_netif_pair_mac_ip_t pairs[TB_MAX_CLIENTS] = {0};
    int idx_map[TB_MAX_CLIENTS] = {0};
    int count = 0;
    for (int i = 0; i < TB_MAX_CLIENTS; i++) {
        if (s_sessions[i].used) {
            memcpy(pairs[count].mac, s_sessions[i].mac, 6);
            idx_map[count] = i;
            count++;
        }
    }
    if (count > 0 && esp_netif_dhcps_get_clients_by_mac(s_netif_ap, count, pairs) == ESP_OK) {
        for (int k = 0; k < count; k++) {
            if (pairs[k].ip.addr == ip_addr) return idx_map[k];
        }
    }
    return -1;
}

void tb_wifi_start_ip_session_min(uint32_t ip_addr, uint16_t minutes) {
    int idx = find_sess_idx_by_ip(ip_addr);
    if (idx < 0) return;
    s_sessions[idx].ip = ip_addr;
    // Si ya estaba autenticado solo se amplía (canje de un voucher mayor)
    if (!s_sessions[idx].authed || minutes > s_sessions[idx].lim_min) {
        s_sessions[idx].authed = 1;
        s_sessions[idx].joined_s = now_s();
        s_sessions[idx].lim_min = minutes;
    }
}

void tb_wifi_start_ip_session(uint32_t ip_addr) {
    tb_wifi_start_ip_session_min(ip_addr, s_session_min);
}

void tb_wifi_stop_ip_session(uint32_t ip_addr) {
    int idx = find_sess_idx_by_ip(ip_addr);
    if (idx >= 0) {
        s_sessions[idx].authed = 0;
        s_sessions[idx].joined_s = 0;
        s_sessions[idx].ip = 0;
    }
    tb_portal_unmark_ip_authed(ip_addr);
}

int tb_wifi_get_ip_rem_s(uint32_t ip_addr) {
    int idx0 = find_sess_idx_by_ip(ip_addr);
    uint16_t lim_min = s_session_min;
    if (idx0 >= 0 && s_sessions[idx0].lim_min) lim_min = s_sessions[idx0].lim_min;
    if (lim_min == 0) return -1;
    uint32_t lim_s = (uint32_t)lim_min * 60U;
    int idx = idx0;
    if (idx >= 0) {
        if (!s_sessions[idx].authed) return (int)lim_s;
        uint32_t elapsed = now_s() - s_sessions[idx].joined_s;
        return (elapsed < lim_s) ? (int)(lim_s - elapsed) : 0;
    }
    return (int)lim_s;
}
