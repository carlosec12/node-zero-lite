#pragma once

#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TB_MAX_WIFI_PROFILES 8
#define TB_MAX_CLIENTS      10   // máx. clientes simultáneos del SoftAP (límite de ESP-IDF en ESP32-S3)
#define TB_SSID_MAX          32
#define TB_PASS_MAX          64

// Marca blanca del portal (clave NVS independiente: no altera la cfg existente)
#define TB_BRAND_NAME_MAX  32
#define TB_BRAND_MSG_MAX   64
#define TB_BRAND_TERMS_MAX 160
#define TB_BRAND_TITLE_MAX 32
#define TB_BRAND_ICON_MAX  8
typedef struct {
    char name[TB_BRAND_NAME_MAX + 1];
    char msg[TB_BRAND_MSG_MAX + 1];
    char terms[TB_BRAND_TERMS_MAX + 1]; // texto legal; si no está vacío se exige aceptación
    char title[TB_BRAND_TITLE_MAX + 1]; // nuevo: campos añadidos al final (migración por prefijo)
    char icon[TB_BRAND_ICON_MAX + 1];   // emoji o texto corto
    char accent[8];                    // color "#RRGGBB"
    char wa[24];                       // WhatsApp: solo dígitos (ej. 59891234567)
    char ig[48];                       // Instagram: usuario sin @
    char web[120];                     // Botón extra / Google Maps (URL https)
    char tt[48];                       // TikTok: usuario sin @
} tb_brand_t;

// Ajustes comerciales y de funciones de red (clave NVS propia)
#define TB_SITE_MAX 24
typedef struct {
    uint8_t adblock;  // 1 = filtrar anuncios/rastreadores por DNS
    uint8_t open_h;   // hora de apertura 0..23 (open_h == close_h => sin horario)
    uint8_t close_h;  // hora de cierre 0..23
    int8_t  tz;       // desplazamiento horario respecto a UTC (-12..14)
    char    site[TB_SITE_MAX + 1]; // nombre del local (multi-tienda)
    uint16_t bw_kbps;   // límite de banda por cliente en kbit/s (0 = sin límite)
    uint16_t proxy_port; // puerto del proxy HTTP local (0 = desactivado)
    uint16_t proxy_sel;  // índice de proxy elegido en modo manual
    uint8_t isolate;     // 1 = aislar clientes de la LAN y entre sí (recomendado)
    uint8_t leads_on;    // 1 = pedir nombre/WhatsApp (leads) en el portal
    uint8_t proxy_mode;  // 0 = apagado, 1 = manual, 2 = automático (vivo más rápido)
    uint8_t open_auto;   // 1 = conectar solo a la red abierta más fuerte cuando no haya enlace
    uint8_t social_mask; // bitmask de redes sociales bloqueadas por DNS (0 = ninguna)
    uint8_t no_video;    // 1 = Modo sin videos (bloquea CDNs de video/streaming por DNS)
} tb_features_t;

// Códigos de acceso (vouchers) de un solo uso con duración propia
#define TB_MAX_VOUCHERS     128
#define TB_VOUCHER_CODE_LEN 8
typedef struct {
    char     code[TB_VOUCHER_CODE_LEN + 1];
    uint16_t minutes;
    uint8_t  used;
} tb_voucher_t;

typedef struct {
    uint8_t      count;
    tb_voucher_t items[TB_MAX_VOUCHERS];
} tb_vouchers_t;

typedef enum {
    TB_MODE_REPEATER_ONLY = 0, // Repetidor + Portal Cautivo (Máximo rendimiento)
    TB_MODE_REPEATER_HID  = 1, // Repetidor + Portal Cautivo + TinyUSB HID
    TB_MODE_CAPTIVE_ONLY  = 2, // Solo SoftAP + Portal Cautivo aislado (sin upstream)
    TB_MODE_PURE_REPEATER = 3, // Solo Repetidor NAPT puro (sin Portal Cautivo)
} tb_mode_t;

typedef struct {
    char     ssid[TB_SSID_MAX + 1];
    char     pass[TB_PASS_MAX + 1];
    uint8_t  priority;   // 0..255 (mayor = preferido)
    uint8_t  auto_join;  // 1 = conectar automáticamente
    uint8_t  used;       // 1 = perfil activo
} tb_wifi_profile_t;

typedef struct {
    uint8_t           mode; // tb_mode_t
    uint8_t           captive_enabled;
    uint8_t           ap_channel;
    uint8_t           ap_max_conn;
    uint8_t           ap_hidden;      // 1 = ocultar SSID del AP
    int8_t            tx_pwr_qdbm;    // 8..80 (en cuartos de dBm, 80 = 20 dBm)
    uint16_t          session_min;    // 0 = ilimitado, >0 = expulsar cliente tras N minutos
    char              ap_ssid[TB_SSID_MAX + 1];
    char              ap_pass[TB_PASS_MAX + 1];
    char              dns_primary[16];
    char              portal_url[96]; // URL opcional al pulsar "Continuar" en el portal cautivo
    char              portal_pass[32];// Clave opcional del portal cautivo (vacío = libre)
    char              admin_pass[32]; // Clave del panel /admin (default 24801389)
    char              sta_mac[18];    // Ej: "02:AA:BB:CC:DD:EE" (vacío = fábrica)
    char              cf_url[96];     // Ej: https://node-zero.<subdominio>.workers.dev
    char              cf_token[64];   // Bearer token del Worker
    uint16_t          cf_interval_s;  // Intervalo de sync en segundos (default 15)
    uint8_t           active_profile; // 0..TB_MAX_WIFI_PROFILES-1
    tb_wifi_profile_t profiles[TB_MAX_WIFI_PROFILES];
} tb_config_t;

esp_err_t tb_nvs_init(void);
esp_err_t tb_config_load(tb_config_t *cfg);
esp_err_t tb_config_save(const tb_config_t *cfg);
void      tb_config_set_defaults(tb_config_t *cfg);
esp_err_t tb_config_add_profile(tb_config_t *cfg, const char *ssid, const char *pass, uint8_t priority);

esp_err_t tb_brand_load(tb_brand_t *b);
esp_err_t tb_brand_save(const tb_brand_t *b);
esp_err_t tb_features_load(tb_features_t *f);
esp_err_t tb_features_save(const tb_features_t *f);

// Restablecimiento de fábrica conservando las credenciales únicas (ap_psk/adm_psk si existen).
esp_err_t tb_config_factory_reset(void);// Recuperación de Wi-Fi: borra redes guardadas y MAC clonada (conserva AP, admin y portal).
esp_err_t tb_config_wifi_recover(void);
// Red abierta temporal: guarda la clave del AP y la restaura al volver a cerrarla.
bool tb_ap_pass_backup(const char *pass);
bool tb_ap_pass_restore(char *out, size_t cap);

// Credenciales únicas de fábrica (claves NVS separadas que priman sobre la cfg).
// Con cadenas vacías se borran y vuelven a aplicarse los valores de la cfg.
esp_err_t tb_provision_set(const char *ap_psk, const char *adm_psk);

esp_err_t tb_vouchers_load(tb_vouchers_t *v);
esp_err_t tb_vouchers_save(const tb_vouchers_t *v);
// Canjea un código no usado: lo marca como usado y devuelve sus minutos.
bool      tb_voucher_redeem(const char *code, uint16_t *minutes);

#ifdef __cplusplus
}
#endif
