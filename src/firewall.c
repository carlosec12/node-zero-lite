#include "firewall.h"
#include "captive_dns.h"
#include "nvs_config.h"
#include "lwip/pbuf.h"
#include "lwip/netif.h"
#include "esp_timer.h"
#include <string.h>

// Política viva (por defecto: portal cerrado y aislamiento activado)
static void *s_ap_netif = NULL;
static volatile bool s_require_auth = true;
static volatile bool s_isolate = true;
static volatile uint16_t s_bw_kbps = 0;

static volatile uint32_t s_drop_unauth = 0;
static volatile uint32_t s_drop_lan = 0;
static volatile uint32_t s_drop_iso = 0;
static volatile uint32_t s_drop_bw = 0;

// Token bucket por cliente (8 slots estáticos, compartido subida/bajada)
#define TB_BW_SLOTS TB_MAX_CLIENTS
typedef struct {
    uint32_t ip;
    uint64_t tokens;   // bytes disponibles
    int64_t  last_us;
    uint8_t  used;
} tb_bw_slot_t;

static tb_bw_slot_t s_bw[TB_BW_SLOTS];

static bool bw_allow(uint32_t ip, uint32_t bytes) {
    uint16_t kbps = s_bw_kbps;
    if (!kbps) return true;
    int64_t now = esp_timer_get_time();
    uint64_t rate = (uint64_t)kbps * 1000ULL / 8ULL; // bytes por segundo
    uint64_t cap = rate / 4ULL + 1600ULL;            // ráfaga ~250 ms
    if (cap < 3000) cap = 3000;
    if (cap > 262144) cap = 262144;

    tb_bw_slot_t *s = NULL;
    tb_bw_slot_t *oldest = &s_bw[0];
    for (int i = 0; i < TB_BW_SLOTS; i++) {
        if (s_bw[i].used && s_bw[i].ip == ip) { s = &s_bw[i]; break; }
        if (!s_bw[i].used && !s) s = &s_bw[i];
        if (s_bw[i].used && s_bw[i].last_us < oldest->last_us) oldest = &s_bw[i];
    }
    if (!s) s = oldest;
    if (!s->used || s->ip != ip) {
        memset(s, 0, sizeof(*s));
        s->used = 1;
        s->ip = ip;
        s->tokens = cap;
        s->last_us = now;
    } else if (now > s->last_us) {
        uint64_t add = (uint64_t)(now - s->last_us) * rate / 1000000ULL;
        s->tokens += add;
        if (s->tokens > cap) s->tokens = cap;
        s->last_us = now;
    }
    if (s->tokens >= (uint64_t)bytes) {
        s->tokens -= (uint64_t)bytes;
        return true;
    }
    return false;
}

static bool is_rfc1918_like(const uint8_t *d) {
    if (d[0] == 10) return true;
    if (d[0] == 172 && d[1] >= 16 && d[1] <= 31) return true;
    if (d[0] == 192 && d[1] == 168) return true;
    if (d[0] == 169 && d[1] == 254) return true;   // link-local
    if (d[0] == 100 && d[1] >= 64 && d[1] <= 127) return true; // CGNAT
    if (d[0] == 127) return true;                  // loopback
    if (d[0] >= 224) return true;                  // multicast / reservado
    return false;
}

// Devuelve 1 consumiendo el paquete (libera el pbuf), 0 para dejarlo pasar.
int tb_fw_ip4_input_hook(void *pv, void *nv) {
    struct pbuf *p = (struct pbuf *)pv;
    struct netif *inp = (struct netif *)nv;
    if (!p || !inp || p->len < 20) return 0;
    if (!s_ap_netif) return 0;

    const uint8_t *iph = (const uint8_t *)p->payload;

    if (inp != (struct netif *)s_ap_netif) {
        // Entrada desde STA / loopback: vigilar bajada hacia clientes del AP
        if (s_bw_kbps && (iph[0] >> 4) == 4) {
            const uint8_t *d = iph + 16;
            if (d[0] == 192 && d[1] == 168 && d[2] == 4 && d[3] != 1 && d[3] != 255) {
                uint32_t key;
                memcpy(&key, d, 4);
                if (!bw_allow(key, p->tot_len)) {
                    s_drop_bw++;
                    pbuf_free(p);
                    return 1;
                }
            }
        }
        return 0;
    }

    // Entrada desde un cliente del SoftAP
    if ((iph[0] >> 4) != 4) return 0;
    int ihl = (iph[0] & 0x0F) * 4;
    if (ihl < 20 || p->len < ihl) return 0;
    const uint8_t *s = iph + 12;
    const uint8_t *d = iph + 16;

    // DHCP (UDP 67/68) siempre permitido
    if (iph[9] == 17 && p->len >= ihl + 4) {
        uint16_t dp = ((uint16_t)iph[ihl] << 8) | iph[ihl + 1];
        if (dp == 67 || dp == 68) return 0;
    }
    // Broadcast limitado
    if (d[0] == 255 && d[1] == 255 && d[2] == 255 && d[3] == 255) return 0;

    // Solo se filtra tráfico cuyo origen sea un cliente del AP
    bool client = (s[0] == 192 && s[1] == 168 && s[2] == 4 && s[3] != 1 && s[3] != 255);
    if (!client) return 0;

    // Destino dentro de la red del AP: solo el propio equipo (.1) o broadcast
    if (d[0] == 192 && d[1] == 168 && d[2] == 4) {
        if (d[3] == 1 || d[3] == 255) return 0; // portal, DNS, admin
        if (s_isolate) { // aislamiento entre clientes
            s_drop_iso++;
            pbuf_free(p);
            return 1;
        }
        return 0;
    }

    uint32_t key;
    memcpy(&key, s, 4);
    // Control real del portal: sin autorizar solo se habla con 192.168.4.1
    if (s_require_auth && !tb_portal_is_ip_authed(key)) {
        s_drop_unauth++;
        pbuf_free(p);
        return 1;
    }
    // Aislamiento LAN: nunca reenviar hacia rangos privados / locales
    if (s_isolate && is_rfc1918_like(d)) {
        s_drop_lan++;
        pbuf_free(p);
        return 1;
    }
    // Bloquear DNS-over-TLS (puerto 853) cuando el filtro social o Modo sin videos está activo para evitar bypass de DNS privado
    const uint8_t *b = (const uint8_t *)p->payload;
    if ((tb_captive_get_social_mask() != 0 || tb_captive_get_no_video()) && (b[9] == 6 || b[9] == 17)) {
        uint16_t ihl = (uint16_t)((b[0] & 0x0F) * 4);
        if (p->len >= ihl + 4) {
            uint16_t dport = (uint16_t)((b[ihl + 2] << 8) | b[ihl + 3]);
            if (dport == 853) {
                pbuf_free(p);
                return 1;
            }
        }
    }
    // Límite de banda por cliente
    if (s_bw_kbps && !bw_allow(key, p->tot_len)) {
        s_drop_bw++;
        pbuf_free(p);
        return 1;
    }
    return 0;
}

void tb_fw_set_ap_netif(void *netif_ap) { s_ap_netif = netif_ap; }

void tb_fw_set_policy(bool require_auth, bool isolate, uint16_t bw_kbps) {
    s_require_auth = require_auth;
    s_isolate = isolate;
    s_bw_kbps = bw_kbps;
}

void tb_fw_set_bw(uint16_t bw_kbps) { s_bw_kbps = bw_kbps; }
void tb_fw_set_isolate(bool isolate) { s_isolate = isolate; }
void tb_fw_set_require_auth(bool require_auth) { s_require_auth = require_auth; }

void tb_fw_counters(uint32_t *dropped_unauth, uint32_t *dropped_lan, uint32_t *dropped_isolate,
                    uint32_t *dropped_bw, uint32_t *total) {
    uint32_t u = s_drop_unauth, l = s_drop_lan, i = s_drop_iso, b = s_drop_bw;
    if (dropped_unauth) *dropped_unauth = u;
    if (dropped_lan) *dropped_lan = l;
    if (dropped_isolate) *dropped_isolate = i;
    if (dropped_bw) *dropped_bw = b;
    if (total) *total = u + l + i + b;
}
