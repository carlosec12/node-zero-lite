#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void tb_url_decode_inplace(char *s);
bool tb_form_get_field(const char *body, const char *key, char *out, size_t out_len);

// Copia segura: siempre deja el destino terminado en NUL.
void tb_str_copy(char *dst, size_t dst_len, const char *src);

// Escapa una cadena para incrustarla en JSON (comillas, barras y control).
void tb_json_escape(const char *in, char *out, size_t out_len);

#ifdef __cplusplus
}
#endif
