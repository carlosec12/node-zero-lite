#include "form_utils.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

void tb_str_copy(char *dst, size_t dst_len, const char *src) {
    if (!dst || dst_len == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= dst_len) n = dst_len - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void tb_json_escape(const char *in, char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    size_t o = 0;
    if (in) {
        for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
            char tmp[8];
            const char *rep = NULL;
            if (*p == '"')       rep = "\\\"";
            else if (*p == '\\') rep = "\\\\";
            else if (*p == '\n') rep = "\\n";
            else if (*p == '\r') rep = "\\r";
            else if (*p == '\t') rep = "\\t";
            else if (*p < 0x20) {
                snprintf(tmp, sizeof(tmp), "\\u%04x", *p);
                rep = tmp;
            }
            size_t need = rep ? strlen(rep) : 1;
            if (o + need + 1 > out_len) break;
            if (rep) { memcpy(out + o, rep, need); o += need; }
            else out[o++] = (char)*p;
        }
    }
    out[o] = '\0';
}

void tb_url_decode_inplace(char *s) {
    char *dst = s;
    while (*s) {
        if (*s == '+') {
            *dst++ = ' ';
            s++;
        } else if (*s == '%' && s[1] && s[2]) {
            char hex[3] = { s[1], s[2], '\0' };
            *dst++ = (char)strtol(hex, NULL, 16);
            s += 3;
        } else {
            *dst++ = *s++;
        }
    }
    *dst = '\0';
}

bool tb_form_get_field(const char *body, const char *key, char *out, size_t out_len) {
    size_t klen = strlen(key);
    const char *p = body;
    while (p && *p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val = p + klen + 1;
            const char *end = strchr(val, '&');
            size_t len = end ? (size_t)(end - val) : strlen(val);
            if (len >= out_len) len = out_len - 1;
            memcpy(out, val, len);
            out[len] = '\0';
            tb_url_decode_inplace(out);
            return true;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    return false;
}
