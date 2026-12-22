#include "catalog.h"
#include "form_utils.h"
#include "nvs.h"
#include <stdio.h>
#include <string.h>

#define CAT_NS    "tb_cat"
#define CAT_KEY   "cat_v1"
#define CAT_MAGIC 0x4E5A4331u // "NZC1"

typedef struct {
    uint32_t magic;
    tb_catalog_t c;
} cat_blob_t;

void tb_catalog_load(tb_catalog_t *c) {
    if (!c) return;
    memset(c, 0, sizeof(*c));
    tb_str_copy(c->title, sizeof(c->title), "Ofertas y Menú");
    nvs_handle_t h;
    if (nvs_open(CAT_NS, NVS_READONLY, &h) != ESP_OK) return;
    cat_blob_t b;
    size_t len = sizeof(b);
    if (nvs_get_blob(h, CAT_KEY, &b, &len) == ESP_OK && len == sizeof(b) && b.magic == CAT_MAGIC) {
        *c = b.c;
    }
    nvs_close(h);
    c->on = c->on ? 1 : 0;
    if (c->count > TB_MAX_CAT_ITEMS) c->count = TB_MAX_CAT_ITEMS;
    c->title[sizeof(c->title) - 1] = '\0';
    for (int i = 0; i < TB_MAX_CAT_ITEMS; i++) {
        c->items[i].emoji[sizeof(c->items[i].emoji) - 1] = '\0';
        c->items[i].name[sizeof(c->items[i].name) - 1] = '\0';
        c->items[i].price[sizeof(c->items[i].price) - 1] = '\0';
        c->items[i].tag[sizeof(c->items[i].tag) - 1] = '\0';
    }
}

bool tb_catalog_save(const tb_catalog_t *c) {
    if (!c) return false;
    cat_blob_t b;
    memset(&b, 0, sizeof(b));
    b.magic = CAT_MAGIC;
    b.c = *c;
    b.c.on = b.c.on ? 1 : 0;
    if (b.c.count > TB_MAX_CAT_ITEMS) b.c.count = TB_MAX_CAT_ITEMS;
    nvs_handle_t h;
    if (nvs_open(CAT_NS, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_blob(h, CAT_KEY, &b, sizeof(b));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}

int tb_catalog_json(const tb_catalog_t *c, char *out, size_t cap) {
    if (!c || !out || cap < 64) return 0;
    static char ti_e[120], em_e[40], nm_e[120], pr_e[80], tg_e[80];
    tb_json_escape(c->title, ti_e, sizeof(ti_e));
    int p = snprintf(out, cap, "{\"on\":%u,\"title\":\"%s\",\"items\":[", (unsigned)c->on, ti_e);
    if (p < 0 || (size_t)p >= cap - 4) return 0;
    bool first = true;
    for (int i = 0; i < c->count && i < TB_MAX_CAT_ITEMS; i++) {
        if (!c->items[i].name[0]) continue;
        tb_json_escape(c->items[i].emoji, em_e, sizeof(em_e));
        tb_json_escape(c->items[i].name, nm_e, sizeof(nm_e));
        tb_json_escape(c->items[i].price, pr_e, sizeof(pr_e));
        tb_json_escape(c->items[i].tag, tg_e, sizeof(tg_e));
        int n = snprintf(out + p, cap - (size_t)p,
            "%s{\"e\":\"%s\",\"n\":\"%s\",\"p\":\"%s\",\"g\":\"%s\"}",
            first ? "" : ",", em_e, nm_e, pr_e, tg_e);
        if (n <= 0 || (size_t)p + (size_t)n >= cap - 3) break;
        p += n;
        first = false;
    }
    int tail = snprintf(out + p, cap - (size_t)p, "]}");
    if (tail > 0 && (size_t)p + (size_t)tail < cap) p += tail;
    else out[cap - 1] = '\0';
    return p;
}
