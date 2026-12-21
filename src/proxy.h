#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

// Proxies gratuitos (HTTP / SOCKS5) gestionados en /storage:
//  - descarga de listas grandes a flash (hasta 1024 proxies)
//  - verificación real de funcionamiento (latencia en ms)
//  - conexión manual (proxy elegido) o automática (el vivo más rápido, con failover)
//  - proxy HTTP local para clientes del AP (puerto configurable) que sale por el proxy activo

#define TB_PROXY_MAX      1024
#define TB_PROXY_BATCH    24

typedef struct {
    uint32_t ip;      // IPv4 en orden de red (bytes a.b.c.d en memoria)
    uint16_t port;
    uint16_t ms;      // latencia de la última prueba
    uint8_t  type;    // 0 = HTTP, 1 = SOCKS5
    uint8_t  alive;   // 1 = verificado funcionando
    uint8_t  fails;
    char     cc[2];   // país de la lista de origen ("US"); vacío = desconocido
} tb_proxy_rec_t;     // 16 bytes con alineación

void     tb_proxy_init(void);                          // carga /storage/proxies.bin
void     tb_proxy_set_mode(uint8_t mode, uint16_t sel); // 0 off, 1 manual, 2 auto
uint8_t  tb_proxy_get_mode(void);
uint16_t tb_proxy_get_sel(void);
uint16_t tb_proxy_port(void);
int      tb_proxy_count(void);
int      tb_proxy_alive_count(void);
int      tb_proxy_active_idx(void);
bool     tb_proxy_get(int idx, tb_proxy_rec_t *out);
bool     tb_proxy_busy(void);

bool     tb_proxy_download_start(const char *url, const char *cc); // cc = país de la lista ("US") o NULL
bool     tb_proxy_test_start(int idx);   // idx >= 0: uno; -1: siguiente lote de 24
bool     tb_proxy_selftest_start(void);
void     tb_proxy_clear(void);

// País del proxy activo ("" si se desconoce)
void     tb_proxy_active_country(char out[3]);

int      tb_proxy_json(char *out, size_t cap, int off, int lim, bool only_alive);
int      tb_proxy_status_json(char *out, size_t cap);

// Servidor proxy HTTP local para clientes del AP (0 = desactivado)
esp_err_t tb_proxy_server_start(uint16_t port);
bool      tb_proxy_server_ready(void);

#ifdef __cplusplus
}
#endif
