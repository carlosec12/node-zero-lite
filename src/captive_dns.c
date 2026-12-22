#include "captive_dns.h"
#include "nvs_config.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include <string.h>

static TaskHandle_t s_dns_task = NULL;
static volatile bool s_dns_running = false;
static int s_sock = -1;
static uint32_t s_upstream_dns = 0; // En orden de red (ej. 1.1.1.1)
static uint32_t s_authed_ips[TB_MAX_CLIENTS] = {0};
static uint32_t s_auth_count = 0;
static volatile bool s_adblock = false;
static volatile uint8_t s_social_mask = 0;
static volatile bool s_no_video = false;
static volatile uint32_t s_blocked = 0;

uint32_t tb_portal_auth_count(void) {
    return s_auth_count;
}

void tb_captive_set_adblock(bool on) {
    s_adblock = on;
}

void tb_captive_set_social_mask(uint8_t mask) {
    s_social_mask = mask;
}

uint8_t tb_captive_get_social_mask(void) {
    return s_social_mask;
}

void tb_captive_set_no_video(bool on) {
    s_no_video = on;
}

bool tb_captive_get_no_video(void) {
    return s_no_video;
}

uint32_t tb_captive_blocked_count(void) {
    return s_blocked;
}

// Lista curada de dominios de publicidad/rastreo (en flash, ~2 KB).
// Se bloquea el dominio y todos sus subdominios.
static const char *const k_ad_hosts[] = {
    "doubleclick.net", "googleadservices.com", "googlesyndication.com",
    "google-analytics.com", "googletagmanager.com", "adservice.google.com",
    "ads.yahoo.com", "adnxs.com", "adsrvr.org", "amazon-adsystem.com",
    "criteo.com", "criteo.net", "taboola.com", "outbrain.com",
    "scorecardresearch.com", "quantserve.com", "zedo.com", "adform.net",
    "advertising.com", "adtechus.com", "rubiconproject.com", "pubmatic.com",
    "openx.net", "casalemedia.com", "smartadserver.com", "33across.com",
    "sharethrough.com", "gumgum.com", "indexww.com", "lijit.com",
    "sovrn.com", "spotxchange.com", "teads.tv", "mgid.com",
    "revcontent.com", "bidswitch.net", "1rx.io", "adroll.com",
    "hotjar.com", "mixpanel.com", "segment.io", "amplitude.com",
    "appsflyer.com", "adjust.com", "branch.io", "flurry.com",
    "unityads.unity3d.com", "applovin.com", "vungle.com", "ironsrc.com",
    "inmobi.com", "mopub.com", "chartboost.com", "supersonicads.com",
    "adcolony.com", "tapjoy.com", "kochava.com", "moatads.com",
    "serving-sys.com", "sizmek.com", "media.net", "yieldmo.com",
    "triplelift.com", "rhythmone.com", "spotx.tv", "emxdgt.com",
    "improvedigital.com", "onaudience.com", "plista.com", "app-measurement.com",
    "crashlytics.com", "ads-twitter.com", "analytics.twitter.com",
    "snap.licdn.com", "analytics.tiktok.com", "ads.tiktok.com", "ct.pinterest.com",
    "mc.yandex.ru", "adsterra.com", "propellerads.com", "popads.net",
    "popcash.net", "onclickads.net", "exoclick.com", "juicyads.com",
    "trafficjunky.com", "clickadu.com", "hilltopads.net", "adcash.com",
    "adnium.com", "adspyglass.com", "tsyndicate.com", "trafficstars.com",
};

// Comparación por sufijo de dominio, sin distinguir mayúsculas
static bool host_social_blocked(const char *host) {
    uint8_t m = s_social_mask;
    if (!m || !host || !host[0]) return false;
    static const struct { uint8_t bit; const char *dom; } k_soc[] = {
        { 0x01, "tiktok.com" }, { 0x01, "tiktokcdn.com" }, { 0x01, "tiktokcdn-us.com" }, { 0x01, "tiktokcdn-eu.com" },
        { 0x01, "tiktokv.com" }, { 0x01, "tiktokv.us" }, { 0x01, "byteoversea.com" }, { 0x01, "byteoversea.net" },
        { 0x01, "ibytedtos.com" }, { 0x01, "ibyteimg.com" }, { 0x01, "muscdn.com" }, { 0x01, "musical.ly" },
        { 0x01, "ttlivecdn.com" }, { 0x01, "bytefcdn-oversea.com" },
        { 0x02, "facebook.com" }, { 0x02, "fbcdn.net" }, { 0x02, "fbsbx.com" }, { 0x02, "fb.com" }, { 0x02, "messenger.com" },
        { 0x02, "fb.watch" }, { 0x02, "facebook.net" }, { 0x02, "akamaihd.net" },
        { 0x04, "instagram.com" }, { 0x04, "cdninstagram.com" }, { 0x04, "ig.me" }, { 0x04, "fbcdn.net" },
        { 0x08, "youtube.com" }, { 0x08, "youtu.be" }, { 0x08, "googlevideo.com" }, { 0x08, "ytimg.com" },
        { 0x08, "youtubei.googleapis.com" }, { 0x08, "yt3.ggpht.com" },
        { 0x10, "x.com" }, { 0x10, "twitter.com" }, { 0x10, "twimg.com" }, { 0x10, "t.co" },
        { 0x20, "whatsapp.com" }, { 0x20, "whatsapp.net" }, { 0x20, "wa.me" },
        { 0x40, "twitch.tv" }, { 0x40, "ttvnw.net" }, { 0x40, "jtvnw.net" },
        { 0x80, "telegram.org" }, { 0x80, "t.me" }, { 0x80, "telegra.ph" },
    };
    size_t hl = strlen(host);
    for (size_t i = 0; i < sizeof(k_soc) / sizeof(k_soc[0]); i++) {
        if (!(m & k_soc[i].bit)) continue;
        const char *d = k_soc[i].dom;
        size_t dl = strlen(d);
        if (hl == dl && strcasecmp(host, d) == 0) return true;
        if (hl > dl && host[hl - dl - 1] == '.' && strcasecmp(host + hl - dl, d) == 0) return true;
    }
    return false;
}

// Modo sin videos: bloquea CDNs dedicados a video/streaming sin tumbar textos ni chats
static bool host_video_blocked(const char *host) {
    if (!s_no_video || !host || !host[0]) return false;
    static const char *const k_vid[] = {
        "googlevideo.com",
        "fb.watch",
        "tiktokv.com", "tiktokv.us",
        "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com",
        "ttlivecdn.com", "byteoversea.com", "byteoversea.net",
        "bytefcdn-oversea.com", "muscdn.com",
        "ttvnw.net", "jtvnw.net",
        "video.twimg.com",
        "vimeocdn.com", "player.vimeo.com",
        "dmcdn.net", "nflxvideo.net",
    };
    size_t hl = strlen(host);
    // Subdominios de video de Facebook / Instagram (ej. video.xx.fbcdn.net, video-mia3-1.xx.fbcdn.net)
    if (hl > 10 && strncasecmp(host, "video", 5) == 0 &&
        strcasecmp(host + hl - 10, ".fbcdn.net") == 0) {
        return true;
    }
    for (size_t i = 0; i < sizeof(k_vid) / sizeof(k_vid[0]); i++) {
        const char *d = k_vid[i];
        size_t dl = strlen(d);
        if (hl == dl && strcasecmp(host, d) == 0) return true;
        if (hl > dl && host[hl - dl - 1] == '.' && strcasecmp(host + hl - dl, d) == 0) return true;
    }
    return false;
}

static bool host_blocked(const char *host) {
    if (!host || !host[0]) return false;
    for (size_t i = 0; i < sizeof(k_ad_hosts) / sizeof(k_ad_hosts[0]); i++) {
        const char *e = k_ad_hosts[i];
        size_t he = strlen(host), le = strlen(e);
        if (he < le) continue;
        const char *tail = host + (he - le);
        bool match = true;
        for (size_t k = 0; k < le; k++) {
            char a = tail[k], b = e[k];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) { match = false; break; }
        }
        if (match && (he == le || tail[-1] == '.')) return true;
    }
    return false;
}

// Extrae el nombre consultado de la sección de pregunta
static bool dns_get_qname(const uint8_t *b, int len, char *out, size_t out_len) {
    if (!b || !out || out_len < 2 || len < 13) return false;
    int p = 12;
    size_t o = 0;
    while (p < len) {
        uint8_t l = b[p];
        if (l == 0) { out[o] = '\0'; return o > 0; }
        if ((l & 0xC0) != 0 || p + 1 + l > len) return false;
        if (o + l + 2 >= out_len) return false;
        if (o) out[o++] = '.';
        memcpy(out + o, b + p + 1, l);
        o += l;
        p += 1 + l;
    }
    return false;
}

void tb_captive_set_upstream_dns(const char *dns_ip) {
    struct in_addr addr;
    if (dns_ip && inet_aton(dns_ip, &addr)) {
        s_upstream_dns = addr.s_addr;
    }
}

void tb_portal_mark_ip_authed(uint32_t ip_addr) {
    if (ip_addr == 0) return;
    for (int i = 0; i < TB_MAX_CLIENTS; i++) {
        if (s_authed_ips[i] == ip_addr) return;
    }
    for (int i = 0; i < TB_MAX_CLIENTS; i++) {
        if (s_authed_ips[i] == 0) { s_authed_ips[i] = ip_addr; s_auth_count++; return; }
    }
    s_authed_ips[0] = ip_addr;
    s_auth_count++;
}

void tb_portal_unmark_ip_authed(uint32_t ip_addr) {
    if (ip_addr == 0) return;
    for (int i = 0; i < TB_MAX_CLIENTS; i++) {
        if (s_authed_ips[i] == ip_addr) s_authed_ips[i] = 0;
    }
}

bool tb_portal_is_ip_authed(uint32_t ip_addr) {
    if (ip_addr == 0) return false;
    for (int i = 0; i < TB_MAX_CLIENTS; i++) {
        if (s_authed_ips[i] == ip_addr) return true;
    }
    return false;
}

void tb_portal_clear_all_auth(void) {
    memset(s_authed_ips, 0, sizeof(s_authed_ips));
}

// Reenvía una consulta DNS al DNS upstream real cuando el cliente ya está autorizado
static int forward_dns_query(uint8_t *buf, int len, int max_len) {
    uint32_t dns_ip = s_upstream_dns ? s_upstream_dns : inet_addr("1.1.1.1");
    int usock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (usock < 0) return -1;

    struct timeval tv = { .tv_sec = 1, .tv_usec = 500000 };
    setsockopt(usock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr.s_addr = dns_ip,
    };

    int rlen = -1;
    if (sendto(usock, buf, len, 0, (struct sockaddr *)&dst, sizeof(dst)) == len) {
        rlen = recvfrom(usock, buf, max_len, 0, NULL, NULL);
    }
    close(usock);
    return rlen;
}

// Localiza el fin de la sección de pregunta (1 pregunta, formato estándar).
// Devuelve -1 si el paquete no es una consulta DNS simple y bien formada.
static int dns_question_end(const uint8_t *b, int len) {
    if (len < 12) return -1;
    if (b[4] != 0 || b[5] != 1) return -1; // QDCOUNT == 1
    int p = 12;
    while (p < len) {
        uint8_t l = b[p];
        if (l == 0) { p++; break; }
        if ((l & 0xC0) == 0xC0) { p += 2; break; }
        if (l & 0xC0) return -1;
        p += 1 + l;
    }
    if (p + 4 > len) return -1; // QTYPE + QCLASS
    return p + 4;
}

// Respuesta DNS A mínima (zero-copy en el mismo buffer UDP) hacia 192.168.4.1
static void dns_task(void *arg) {
    uint8_t buf[512];
    struct sockaddr_in bind_addr = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };

    s_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s_sock < 0) {
        s_dns_task = NULL;
        vTaskDelete(NULL);
        return;
    }

    int opt = 1;
    setsockopt(s_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (bind(s_sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        close(s_sock);
        s_sock = -1;
        s_dns_task = NULL;
        vTaskDelete(NULL);
        return;
    }

    const uint8_t ip_bytes[4] = {192, 168, 4, 1};

    while (s_dns_running) {
        struct sockaddr_in client = {0};
        socklen_t client_len = sizeof(client);
        int len = recvfrom(s_sock, buf, sizeof(buf) - 16, 0, (struct sockaddr *)&client, &client_len);
        if (len < 12) continue;
        int qend = dns_question_end(buf, len);
        if (qend < 0) continue;

        // Si el cliente ya pasó el portal cautivo, resolver DNS real (internet funcional)
        if (tb_portal_is_ip_authed(client.sin_addr.s_addr)) {
            // Filtro ligero de publicidad/rastreo, redes sociales y Modo sin videos por DNS
            if (s_adblock || s_social_mask || s_no_video) {
                char host[128];
                if (dns_get_qname(buf, len, host, sizeof(host)) &&
                    ((s_adblock && host_blocked(host)) ||
                     (s_social_mask && host_social_blocked(host)) ||
                     (s_no_video && host_video_blocked(host)))) {
                    buf[2] = 0x81; // QR + RD
                    buf[3] = 0x83; // RA + NXDOMAIN
                    memset(buf + 6, 0, 6);
                    sendto(s_sock, buf, qend, 0, (struct sockaddr *)&client, client_len);
                    s_blocked++;
                    continue;
                }
            }
            int rlen = forward_dns_query(buf, len, sizeof(buf));
            if (rlen > 0) {
                sendto(s_sock, buf, rlen, 0, (struct sockaddr *)&client, client_len);
            }
            continue;
        }

        // Cliente no autorizado aún: responder 192.168.4.1 para disparar portal cautivo
        buf[2] = 0x81;
        buf[3] = 0x80;
        buf[6] = 0x00; buf[7] = 0x01;
        buf[8] = 0x00; buf[9] = 0x00;
        buf[10] = 0x00; buf[11] = 0x00;

        int p = qend; // solo cabecera + pregunta (descarta registros extra)
        buf[p++] = 0xC0; buf[p++] = 0x0C; // Name pointer -> offset 12
        buf[p++] = 0x00; buf[p++] = 0x01; // Type A
        buf[p++] = 0x00; buf[p++] = 0x01; // Class IN
        buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x0A; // TTL 10s (expira rápido al autorizar)
        buf[p++] = 0x00; buf[p++] = 0x04; // RDLENGTH 4
        memcpy(&buf[p], ip_bytes, 4);
        p += 4;

        sendto(s_sock, buf, p, 0, (struct sockaddr *)&client, client_len);
    }

    if (s_sock >= 0) {
        close(s_sock);
        s_sock = -1;
    }
    s_dns_task = NULL;
    vTaskDelete(NULL);
}

esp_err_t tb_captive_dns_start(void) {
    if (s_dns_running) return ESP_OK;
    tb_features_t f;
    tb_features_load(&f);
    s_adblock = (f.adblock != 0);
    s_social_mask = f.social_mask;
    s_no_video = (f.no_video != 0);
    s_dns_running = true;
    BaseType_t ok = xTaskCreate(dns_task, "tb_dns", 4096, NULL, 4, &s_dns_task);
    if (ok != pdPASS) {
        s_dns_running = false;
        return ESP_FAIL;
    }
    return ESP_OK;
}

void tb_captive_dns_stop(void) {
    s_dns_running = false;
    if (s_sock >= 0) {
        close(s_sock);
        s_sock = -1;
    }
}
