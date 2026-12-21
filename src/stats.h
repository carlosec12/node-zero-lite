#pragma once

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Contadores diarios persistentes (se reinician al cambiar de día local)
typedef struct {
    uint32_t day;         // días desde epoch (hora local); 0 = reloj sin sincronizar
    uint32_t logins;      // ingresos autorizados por el portal
    uint32_t vouchers;    // vouchers canjeados
    uint32_t blocked_dns; // dominios publicitarios bloqueados por DNS
    uint32_t blocked_fw;  // paquetes bloqueados por el firewall (portal/LAN/aislamiento/banda)
    uint32_t leads;       // contactos captados
} tb_stats_t;

// Carga /storage/stats.bin y lanza la tarea que acumula y guarda cada ~20 s.
void tb_stats_start(void);
void tb_stats_set_tz(int8_t tz);
void tb_stats_snapshot(tb_stats_t *out);

void tb_stats_add_login(void);
void tb_stats_add_voucher(void);
void tb_stats_add_lead(void);

// ---- Leads (nombre + WhatsApp con consentimiento) en /storage/leads.bin ----
#define TB_LEADS_MAX 2000
int  tb_leads_count(void);
int  tb_leads_append(const char *name, const char *phone); // devuelve total o -1
int  tb_leads_json(char *out, size_t cap, int max_items);
bool tb_leads_get(int idx, uint32_t *ts, char *name, size_t name_cap, char *phone, size_t phone_cap);
void tb_leads_clear(void);

// ---- Registro de accesos al portal (/storage/access.bin, anillo de 64) ----
#define TB_ACCESS_MAX 64
void tb_access_add(uint32_t ip, uint8_t method, const char *code); // 0 clave, 1 voucher, 2 libre
int  tb_access_json(char *out, size_t cap, int max_items);
void tb_access_clear(void);

#ifdef __cplusplus
}
#endif
