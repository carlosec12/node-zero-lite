#include "stats.h"
#include "firewall.h"
#include "captive_dns.h"
#include "storage.h"
#include "nvs_config.h"
#include "form_utils.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_timer.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static const char *TAG = "tb_stats";
#define STATS_PATH "/storage/stats.bin"
#define STATS_MAGIC 0x4E5A5354U // "NZST"

typedef struct {
    uint32_t magic;
    tb_stats_t s;
} stats_file_t;

static tb_stats_t s_st = {0};
static volatile bool s_dirty = false;
static volatile int8_t s_tz = -3;
static uint32_t s_last_dns = 0, s_last_fw = 0;

static void stats_save(void) {
    stats_file_t f = { .magic = STATS_MAGIC, .s = s_st };
    FILE *fp = fopen(STATS_PATH, "wb");
    if (!fp) return;
    fwrite(&f, sizeof(f), 1, fp);
    fclose(fp);
    s_dirty = false;
}

static void stats_load(void) {
    memset(&s_st, 0, sizeof(s_st));
    FILE *fp = fopen(STATS_PATH, "rb");
    if (!fp) return;
    stats_file_t f;
    if (fread(&f, sizeof(f), 1, fp) == 1 && f.magic == STATS_MAGIC) {
        s_st = f.s;
    }
    fclose(fp);
}

static uint32_t local_day(void) {
    time_t t = time(NULL);
    if (t < 1700000000) return 0;
    int64_t d = ((int64_t)t + (int64_t)s_tz * 3600) / 86400;
    if (d < 0) d = 0;
    return (uint32_t)d;
}

static void stats_task(void *arg) {
    (void)arg;
    int64_t last_save_us = 0;
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(5000));

        // Acumular bloqueos (diferencia contra el último valor observado)
        uint32_t dns = tb_captive_blocked_count();
        uint32_t fw = 0;
        tb_fw_counters(NULL, NULL, NULL, NULL, &fw);
        uint32_t dd = (dns >= s_last_dns) ? (dns - s_last_dns) : dns;
        uint32_t df = (fw >= s_last_fw) ? (fw - s_last_fw) : fw;
        s_last_dns = dns;
        s_last_fw = fw;
        if (dd) { s_st.blocked_dns += dd; s_dirty = true; }
        if (df) { s_st.blocked_fw += df; s_dirty = true; }

        // Cambio de día local
        uint32_t day = local_day();
        if (day) {
            if (s_st.day == 0) {
                s_st.day = day;
                s_dirty = true;
            } else if (day != s_st.day) {
                s_st.day = day;
                s_st.logins = s_st.vouchers = s_st.blocked_dns = s_st.blocked_fw = s_st.leads = 0;
                s_dirty = true;
            }
        }

        int64_t now = esp_timer_get_time();
        if (s_dirty && (now - last_save_us) > 20LL * 1000000LL) {
            stats_save();
            last_save_us = now;
        }
    }
}

void tb_stats_start(void) {
    stats_load();
    tb_features_t feat;
    if (tb_features_load(&feat) == ESP_OK) s_tz = feat.tz;
    s_last_dns = tb_captive_blocked_count();
    tb_fw_counters(NULL, NULL, NULL, NULL, &s_last_fw);
    s_dirty = true;
    xTaskCreate(stats_task, "tb_stats", 2560, NULL, 1, NULL);
    ESP_LOGW(TAG, "stats cargados: día=%u ingresos=%u", (unsigned)s_st.day, (unsigned)s_st.logins);
}

void tb_stats_set_tz(int8_t tz) { s_tz = tz; }

void tb_stats_snapshot(tb_stats_t *out) {
    if (out) *out = s_st;
}

void tb_stats_add_login(void) { s_st.logins++; s_dirty = true; }
void tb_stats_add_voucher(void) { s_st.vouchers++; s_dirty = true; }
void tb_stats_add_lead(void) { s_st.leads++; s_dirty = true; }

// ---------------- Leads (registro binario compacto) ----------------
#define LEADS_PATH "/storage/leads.bin"

typedef struct {
    uint32_t ts;
    char name[24];
    char phone[20];
} __attribute__((packed)) tb_lead_rec_t;

static bool lead_sanitize(char *dst, size_t cap, const char *src) {
    if (!dst || cap < 2) return false;
    dst[0] = '\0';
    if (!src) return false;
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p && o + 1 < cap; p++) {
        unsigned char c = *p;
        if (c < 0x20 || c == 0x7f) c = ' ';
        if (c == '"' || c == '\\' || c == ',') continue;
        dst[o++] = (char)c;
    }
    while (o && dst[o - 1] == ' ') o--;
    dst[o] = '\0';
    return o > 0;
}

int tb_leads_count(void) {
    FILE *fp = fopen(LEADS_PATH, "rb");
    if (!fp) return 0;
    uint32_t cnt = 0;
    if (fread(&cnt, sizeof(cnt), 1, fp) != 1) cnt = 0;
    fclose(fp);
    if (cnt > TB_LEADS_MAX) cnt = TB_LEADS_MAX;
    return (int)cnt;
}

int tb_leads_append(const char *name, const char *phone) {
    char nm[24], ph[20];
    if (!lead_sanitize(nm, sizeof(nm), name)) return -1;
    if (!lead_sanitize(ph, sizeof(ph), phone) || strlen(ph) < 5) return -1;

    FILE *fp = fopen(LEADS_PATH, "r+b");
    if (!fp) {
        fp = fopen(LEADS_PATH, "w+b");
        if (!fp) return -1;
        uint32_t z = 0;
        fwrite(&z, sizeof(z), 1, fp);
    }
    uint32_t cnt = 0;
    fseek(fp, 0, SEEK_SET);
    if (fread(&cnt, sizeof(cnt), 1, fp) != 1) cnt = 0;
    if (cnt >= TB_LEADS_MAX) { fclose(fp); return -1; }

    tb_lead_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    time_t t = time(NULL);
    rec.ts = (t > 1700000000) ? (uint32_t)t : 0;
    snprintf(rec.name, sizeof(rec.name), "%s", nm);
    snprintf(rec.phone, sizeof(rec.phone), "%s", ph);

    fseek(fp, (long)(sizeof(uint32_t) + (size_t)cnt * sizeof(rec)), SEEK_SET);
    size_t w = fwrite(&rec, sizeof(rec), 1, fp);
    cnt++;
    fseek(fp, 0, SEEK_SET);
    fwrite(&cnt, sizeof(cnt), 1, fp);
    fclose(fp);
    if (w != 1) return -1;
    tb_stats_add_lead();
    return (int)cnt;
}

int tb_leads_json(char *out, size_t cap, int max_items) {
    if (!out || cap < 4) return 0;
    if (max_items > 30) max_items = 30;
    if (max_items < 0) max_items = 0;
    size_t pos = 0;
    int n = 0;
    out[pos++] = '[';
    FILE *fp = fopen(LEADS_PATH, "rb");
    if (fp) {
        uint32_t cnt = 0;
        if (fread(&cnt, sizeof(cnt), 1, fp) == 1) {
            if (cnt > TB_LEADS_MAX) cnt = TB_LEADS_MAX;
            int start = (int)cnt - max_items;
            if (start < 0) start = 0;
            for (int i = (int)cnt - 1; i >= start; i--) {
                tb_lead_rec_t r;
                if (fseek(fp, (long)(sizeof(uint32_t) + (size_t)i * sizeof(r)), SEEK_SET) != 0) break;
                if (fread(&r, sizeof(r), 1, fp) != 1) continue;
                r.name[sizeof(r.name) - 1] = '\0';
                r.phone[sizeof(r.phone) - 1] = '\0';
                char ne[120], pe[100];
                tb_json_escape(r.name, ne, sizeof(ne));
                tb_json_escape(r.phone, pe, sizeof(pe));
                int w = snprintf(out + pos, cap - pos, "%s{\"t\":%u,\"n\":\"%s\",\"p\":\"%s\"}",
                                 (pos > 1) ? "," : "", (unsigned)r.ts, ne, pe);
                if (w <= 0 || pos + (size_t)w >= cap - 2) break;
                pos += (size_t)w;
                n++;
            }
        }
        fclose(fp);
    }
    out[pos++] = ']';
    out[pos] = '\0';
    return n;
}

void tb_leads_clear(void) {
    remove(LEADS_PATH);
    s_st.leads = 0;
    s_dirty = true;
}

bool tb_leads_get(int idx, uint32_t *ts, char *name, size_t name_cap, char *phone, size_t phone_cap) {
    if (idx < 0 || !name || name_cap < 2 || !phone || phone_cap < 2) return false;
    FILE *fp = fopen(LEADS_PATH, "rb");
    if (!fp) return false;
    uint32_t cnt = 0;
    if (fread(&cnt, sizeof(cnt), 1, fp) != 1 || cnt > TB_LEADS_MAX || (uint32_t)idx >= cnt) {
        fclose(fp);
        return false;
    }
    tb_lead_rec_t r;
    bool ok = false;
    if (fseek(fp, (long)(sizeof(uint32_t) + (size_t)idx * sizeof(r)), SEEK_SET) == 0 &&
        fread(&r, sizeof(r), 1, fp) == 1) {
        r.name[sizeof(r.name) - 1] = '\0';
        r.phone[sizeof(r.phone) - 1] = '\0';
        tb_str_copy(name, name_cap, r.name);
        tb_str_copy(phone, phone_cap, r.phone);
        if (ts) *ts = r.ts;
        ok = true;
    }
    fclose(fp);
    return ok;
}

// ---------------- Registro de accesos al portal ----------------
#define ACCESS_PATH "/storage/access.bin"

typedef struct {
    uint32_t ts;
    uint32_t ip;
    uint8_t  method;  // 0 clave, 1 voucher, 2 libre
    char     code[9];
} tb_access_rec_t;

static tb_access_rec_t s_acc[TB_ACCESS_MAX];

static int access_load(void) {
    FILE *fp = fopen(ACCESS_PATH, "rb");
    if (!fp) return 0;
    uint32_t cnt = 0;
    if (fread(&cnt, sizeof(cnt), 1, fp) != 1 || cnt > TB_ACCESS_MAX) cnt = 0;
    if (cnt) (void)fread(s_acc, sizeof(tb_access_rec_t), cnt, fp);
    fclose(fp);
    return (int)cnt;
}

static void access_save(int cnt) {
    FILE *fp = fopen(ACCESS_PATH, "wb");
    if (!fp) return;
    uint32_t c = (uint32_t)cnt;
    fwrite(&c, sizeof(c), 1, fp);
    if (cnt) fwrite(s_acc, sizeof(tb_access_rec_t), (size_t)cnt, fp);
    fclose(fp);
}

void tb_access_add(uint32_t ip, uint8_t method, const char *code) {
    int cnt = access_load();
    if (cnt >= TB_ACCESS_MAX) {
        memmove(&s_acc[0], &s_acc[1], sizeof(tb_access_rec_t) * (TB_ACCESS_MAX - 1));
        cnt = TB_ACCESS_MAX - 1;
    }
    tb_access_rec_t *r = &s_acc[cnt];
    memset(r, 0, sizeof(*r));
    time_t now = time(NULL);
    r->ts = (now > 1700000000) ? (uint32_t)now : 0; // 0 = reloj sin sincronizar
    r->ip = ip;
    r->method = method;
    if (code) snprintf(r->code, sizeof(r->code), "%s", code);
    access_save(cnt + 1);
}

int tb_access_json(char *out, size_t cap, int max_items) {
    if (!out || cap < 8) return 0;
    int cnt = access_load();
    if (max_items > cnt) max_items = cnt;
    size_t pos = 0;
    out[pos++] = '[';
    for (int i = 0; i < max_items; i++) {
        const tb_access_rec_t *r = &s_acc[cnt - 1 - i]; // más reciente primero
        char ip[16];
        snprintf(ip, sizeof(ip), "%u.%u.%u.%u", (unsigned)(r->ip & 255), (unsigned)((r->ip >> 8) & 255),
                 (unsigned)((r->ip >> 16) & 255), (unsigned)((r->ip >> 24) & 255));
        char code_e[40];
        tb_json_escape(r->code, code_e, sizeof(code_e));
        int w = snprintf(out + pos, cap - pos, "%s{\"t\":%u,\"ip\":\"%s\",\"m\":%u,\"c\":\"%s\"}",
                         i ? "," : "", (unsigned)r->ts, ip, (unsigned)r->method, code_e);
        if (w <= 0 || pos + (size_t)w >= cap - 2) break;
        pos += (size_t)w;
    }
    out[pos++] = ']';
    out[pos] = '\0';
    return (int)pos;
}

void tb_access_clear(void) { remove(ACCESS_PATH); }
