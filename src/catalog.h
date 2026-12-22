#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TB_MAX_CAT_ITEMS 6

typedef struct {
    char emoji[8];
    char name[28];
    char price[16];
    char tag[16];
} tb_cat_item_t;

typedef struct {
    uint8_t on;
    char title[28];
    uint8_t count;
    tb_cat_item_t items[TB_MAX_CAT_ITEMS];
} tb_catalog_t;

void tb_catalog_load(tb_catalog_t *c);
bool tb_catalog_save(const tb_catalog_t *c);
int  tb_catalog_json(const tb_catalog_t *c, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
