#include "pago.h"
#include "form_utils.h"
#include "nvs.h"
#include "esp_log.h"
#include <string.h>
#include <stdio.h>

// Datos de cobro PagoMóvil en su propio namespace NVS (no viajan en el backup).
#define PAGO_NS       "tb_pago"
#define PAGO_KEY_V1   "cfg_v1"
#define PAGO_MAGIC_V1 0x4E5A5047u // "NZPG"
#define PAGO_KEY      "cfg_v2"
#define PAGO_MAGIC    0x4E5A5032u // "NZP2"

typedef struct {
    uint8_t on;
    char phone[16];
    char id[16];
    char bank[24];
    char amount[16];
} pago_v1_t;

typedef struct {
    uint32_t magic;
    pago_v1_t p;
} pago_blob_v1_t;

typedef struct {
    uint32_t magic;
    tb_pago_t p;
} pago_blob_t;

void tb_pago_load(tb_pago_t *p) {
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->minutes = 60;
    nvs_handle_t h;
    if (nvs_open(PAGO_NS, NVS_READONLY, &h) != ESP_OK) return;
    pago_blob_t b;
    size_t len = sizeof(b);
    if (nvs_get_blob(h, PAGO_KEY, &b, &len) == ESP_OK && len == sizeof(b) && b.magic == PAGO_MAGIC) {
        *p = b.p;
    } else {
        pago_blob_v1_t b1;
        size_t l1 = sizeof(b1);
        if (nvs_get_blob(h, PAGO_KEY_V1, &b1, &l1) == ESP_OK && l1 == sizeof(b1) && b1.magic == PAGO_MAGIC_V1) {
            p->on = b1.p.on;
            tb_str_copy(p->phone, sizeof(p->phone), b1.p.phone);
            tb_str_copy(p->id, sizeof(p->id), b1.p.id);
            tb_str_copy(p->bank, sizeof(p->bank), b1.p.bank);
            tb_str_copy(p->amount, sizeof(p->amount), b1.p.amount);
        }
    }
    nvs_close(h);
    p->phone[sizeof(p->phone) - 1] = '\0';
    p->id[sizeof(p->id) - 1] = '\0';
    p->bank[sizeof(p->bank) - 1] = '\0';
    p->amount[sizeof(p->amount) - 1] = '\0';
    p->usd[sizeof(p->usd) - 1] = '\0';
    p->plan[sizeof(p->plan) - 1] = '\0';
    p->note[sizeof(p->note) - 1] = '\0';
    if (p->minutes == 0) p->minutes = 60;
    p->on = p->on ? 1 : 0;
}

bool tb_pago_save(const tb_pago_t *p) {
    if (!p) return false;
    pago_blob_t b;
    memset(&b, 0, sizeof(b));
    b.magic = PAGO_MAGIC;
    b.p = *p;
    b.p.on = b.p.on ? 1 : 0;
    if (b.p.minutes == 0) b.p.minutes = 60;
    if (b.p.minutes > 1440) b.p.minutes = 1440;
    nvs_handle_t h;
    if (nvs_open(PAGO_NS, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_blob(h, PAGO_KEY, &b, sizeof(b));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}

int tb_pago_json(const tb_pago_t *p, char *out, size_t cap) {
    if (!p || !out || cap < 32) return 0;
    static char ph_e[80], id_e[80], bk_e[120], am_e[80], us_e[64], pl_e[140], nt_e[260];
    tb_json_escape(p->phone, ph_e, sizeof(ph_e));
    tb_json_escape(p->id, id_e, sizeof(id_e));
    tb_json_escape(p->bank, bk_e, sizeof(bk_e));
    tb_json_escape(p->amount, am_e, sizeof(am_e));
    tb_json_escape(p->usd, us_e, sizeof(us_e));
    tb_json_escape(p->plan, pl_e, sizeof(pl_e));
    tb_json_escape(p->note, nt_e, sizeof(nt_e));
    int n = snprintf(out, cap,
        "{\"on\":%u,\"phone\":\"%s\",\"id\":\"%s\",\"bank\":\"%s\",\"amount\":\"%s\","
        "\"usd\":\"%s\",\"plan\":\"%s\",\"min\":%u,\"note\":\"%s\"}",
        (unsigned)p->on, ph_e, id_e, bk_e, am_e, us_e, pl_e, (unsigned)p->minutes, nt_e);
    if (n < 0 || (size_t)n >= cap) n = (int)cap - 1;
    return n;
}
