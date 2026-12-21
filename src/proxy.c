#include "proxy.h"
#include "captive_dns.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <time.h>

static const char *TAG = "tb_proxy";
#define PROXY_PATH "/storage/proxies.bin"
#define PROXY_MAGIC 0x4E5A5058U // "NZPX"

// ---------------- Lista en RAM (estática, sin malloc) ----------------
static tb_proxy_rec_t s_list[TB_PROXY_MAX];
static uint16_t s_count = 0;
static volatile uint8_t s_mode = 0; // 0 off, 1 manual, 2 auto
static volatile uint16_t s_sel = 0;
static bool s_task_ready = false;
static SemaphoreHandle_t s_file_mtx = NULL;
static volatile bool s_flags_dirty = false;

// ---------------- Estado de operaciones en segundo plano ----------------
static volatile bool s_busy = false;
static volatile uint8_t s_op = 0; // 0 idle, 1 download, 2 test, 3 selftest
static volatile uint32_t s_op_done = 0;
static volatile uint32_t s_op_total = 0;
static volatile uint32_t s_op_added = 0;
static volatile bool s_op_err = false;
static char s_op_msg[64] = "";
static uint16_t s_test_cursor = 0;
static int s_test_idx = -1;
static char s_dl_url[160] = "";
static volatile bool s_st_done = false;
static volatile bool s_st_ok = false;
static volatile int s_st_ms = 0;
static char s_st_err[48] = "";

static void copy_cap(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void rec_format_ip(uint32_t ip, char *out, size_t cap) {
    snprintf(out, cap, "%u.%u.%u.%u", (unsigned)(ip & 255), (unsigned)((ip >> 8) & 255),
             (unsigned)((ip >> 16) & 255), (unsigned)((ip >> 24) & 255));
}

// ---------------- País de origen de la lista (2 letras) ----------------
static char s_dl_cc[2];

static void cc_norm(const char *cc, char out[2]) {
    out[0] = out[1] = 0;
    if (!cc || !cc[0] || !cc[1]) return;
    char a = (cc[0] >= 'a' && cc[0] <= 'z') ? (char)(cc[0] - 32) : cc[0];
    char b = (cc[1] >= 'a' && cc[1] <= 'z') ? (char)(cc[1] - 32) : cc[1];
    if (a < 'A' || a > 'Z' || b < 'A' || b > 'Z') return;
    out[0] = a;
    out[1] = b;
}

// ---------------- Persistencia ----------------
static void load_file(void) {
    s_count = 0;
    FILE *fp = fopen(PROXY_PATH, "rb");
    if (!fp) return;
    uint32_t magic = 0;
    uint16_t cnt = 0, rsz = 0;
    if (fread(&magic, 4, 1, fp) == 1 && fread(&cnt, 2, 1, fp) == 1 && fread(&rsz, 2, 1, fp) == 1 &&
        magic == PROXY_MAGIC && rsz == sizeof(tb_proxy_rec_t)) {
        if (cnt > TB_PROXY_MAX) cnt = TB_PROXY_MAX;
        size_t got = fread(s_list, sizeof(tb_proxy_rec_t), cnt, fp);
        s_count = (uint16_t)got;
    }
    fclose(fp);
}

static void save_file(void) {
    if (s_file_mtx && xSemaphoreTake(s_file_mtx, pdMS_TO_TICKS(2000)) != pdTRUE) return;
    FILE *fp = fopen(PROXY_PATH, "wb");
    if (fp) {
        uint32_t magic = PROXY_MAGIC;
        uint16_t cnt = s_count;
        uint16_t rsz = sizeof(tb_proxy_rec_t);
        fwrite(&magic, 4, 1, fp);
        fwrite(&cnt, 2, 1, fp);
        fwrite(&rsz, 2, 1, fp);
        if (cnt) fwrite(s_list, sizeof(tb_proxy_rec_t), cnt, fp);
        fclose(fp);
    }
    if (s_file_mtx) xSemaphoreGive(s_file_mtx);
}

// ---------------- Selección de proxy activo ----------------
static int pick_proxy(int skip) {
    uint8_t mode = s_mode;
    if (mode == 1) {
        if (s_sel < s_count && (int)s_sel != skip) return (int)s_sel;
        return -1;
    }
    if (mode == 2) {
        int best = -1;
        uint32_t bestms = 0xFFFFFFFFU;
        for (int i = 0; i < s_count; i++) {
            if (!s_list[i].alive || i == skip) continue;
            uint32_t ms = s_list[i].ms ? s_list[i].ms : 1;
            if (ms < bestms) { bestms = ms; best = i; }
        }
        return best;
    }
    return -1;
}

int tb_proxy_active_idx(void) {
    int best = -1;
    uint32_t bestms = 0xFFFFFFFFU;
    if (s_mode == 1) {
        if (s_sel < s_count) return (int)s_sel;
        return -1;
    }
    if (s_mode == 2) {
        for (int i = 0; i < s_count; i++) {
            if (!s_list[i].alive) continue;
            uint32_t ms = s_list[i].ms ? s_list[i].ms : 1;
            if (ms < bestms) { bestms = ms; best = i; }
        }
    }
    return best;
}

void tb_proxy_active_country(char out[3]) {
    out[0] = out[1] = out[2] = '\0';
    int idx = tb_proxy_active_idx();
    if (idx >= 0) {
        out[0] = s_list[idx].cc[0];
        out[1] = s_list[idx].cc[1];
    }
}

static void mark_failed(int idx) {
    if (idx < 0 || idx >= s_count) return;
    if (s_list[idx].fails < 255) s_list[idx].fails++;
    if (s_mode == 2) {
        if (s_list[idx].alive || s_list[idx].fails >= 2) {
            s_list[idx].alive = 0;
            s_flags_dirty = true;
        }
    }
}

// ---------------- API básica ----------------
void tb_proxy_init(void) {
    if (!s_file_mtx) s_file_mtx = xSemaphoreCreateMutex();
    load_file();
    s_task_ready = true;
    ESP_LOGW(TAG, "lista de proxies cargada: %u (HTTP/SOCKS5)", (unsigned)s_count);
}

void tb_proxy_set_mode(uint8_t mode, uint16_t sel) {
    if (mode > 2) mode = 0;
    s_mode = mode;
    s_sel = sel;
}

uint8_t tb_proxy_get_mode(void) { return s_mode; }
uint16_t tb_proxy_get_sel(void) { return s_sel; }
int tb_proxy_count(void) { return (int)s_count; }
bool tb_proxy_busy(void) { return s_busy; }

int tb_proxy_alive_count(void) {
    int n = 0;
    for (int i = 0; i < s_count; i++) if (s_list[i].alive) n++;
    return n;
}

bool tb_proxy_get(int idx, tb_proxy_rec_t *out) {
    if (idx < 0 || idx >= s_count) return false;
    if (out) *out = s_list[idx];
    return true;
}

void tb_proxy_clear(void) {
    s_count = 0;
    s_sel = 0;
    s_mode = 0; // sin proxies no puede quedar un modo activo
    s_test_cursor = 0;
    save_file();
}

// ---------------- Utilidades de red (sockets lwIP) ----------------
static int tcp_connect_to(uint32_t ip, uint16_t port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = ip;

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int r = connect(fd, (struct sockaddr *)&a, sizeof(a));
    if (r < 0 && errno != EINPROGRESS && errno != EWOULDBLOCK) {
        close(fd);
        return -1;
    }
    if (r < 0) {
        fd_set wf;
        FD_ZERO(&wf);
        FD_SET(fd, &wf);
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        r = select(fd + 1, NULL, &wf, NULL, &tv);
        if (r <= 0) { close(fd); return -1; }
        int soerr = 0;
        socklen_t sl = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0) {
            close(fd);
            return -1;
        }
    }
    if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    struct timeval stv;
    stv.tv_sec = 4;
    stv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &stv, sizeof(stv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
    return fd;
}

static int send_all(int fd, const void *data, int len) {
    const uint8_t *p = (const uint8_t *)data;
    int sent = 0;
    while (sent < len) {
        int r = send(fd, p + sent, len - sent, 0);
        if (r <= 0) {
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
            return -1;
        }
        sent += r;
    }
    return 0;
}

static int recv_exact(int fd, void *buf, int len) {
    uint8_t *p = (uint8_t *)buf;
    int got = 0;
    while (got < len) {
        int r = recv(fd, p + got, len - got, 0);
        if (r <= 0) {
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
            return -1;
        }
        got += r;
    }
    return 0;
}

// Lee una respuesta corta (cabeceras HTTP) con timeout del socket
static int read_reply(int fd, char *buf, int cap) {
    int n = 0;
    while (n < cap - 1) {
        int r = recv(fd, buf + n, cap - 1 - n, 0);
        if (r <= 0) break;
        n += r;
        buf[n] = '\0';
        if (strstr(buf, "\r\n\r\n") || n >= 64) break;
    }
    if (n > 0) buf[n] = '\0';
    return n;
}

static bool http_reply_ok(const char *buf, int n) {
    if (n <= 0) return false;
    if (strncmp(buf, "HTTP/", 5) != 0) return false;
    return strstr(buf, " 200") != NULL || strstr(buf, " 204") != NULL;
}

// ---------------- Verificación de proxies ----------------
static bool probe_one(const tb_proxy_rec_t *r, uint16_t *ms_out) {
    static const char *req_abs =
        "GET http://connectivitycheck.gstatic.com/generate_204 HTTP/1.1\r\n"
        "Host: connectivitycheck.gstatic.com\r\nUser-Agent: NodeZero\r\nConnection: close\r\n\r\n";
    static const char *req_origin =
        "GET /generate_204 HTTP/1.1\r\n"
        "Host: connectivitycheck.gstatic.com\r\nUser-Agent: NodeZero\r\nConnection: close\r\n\r\n";
    static const char host[] = "connectivitycheck.gstatic.com";
    char buf[384];

    int64_t t0 = esp_timer_get_time();
    int fd = tcp_connect_to(r->ip, r->port, 3500);
    if (fd < 0) return false;
    bool ok = false;

    if (r->type == 0) {
        if (send_all(fd, req_abs, (int)strlen(req_abs)) == 0) {
            int n = read_reply(fd, buf, sizeof(buf));
            if (n > 0 && http_reply_ok(buf, n) && (strstr(buf, " 204") || strstr(buf, " 200"))) ok = true;
        }
    } else if (r->type == 1) {
        uint8_t g[3] = {5, 1, 0};
        uint8_t rep[2] = {0, 0};
        if (send_all(fd, g, 3) == 0 && recv_exact(fd, rep, 2) == 0 && rep[0] == 5 && rep[1] == 0) {
            uint8_t rq[4 + 1 + 255 + 2];
            int l = 0;
            uint8_t hl = (uint8_t)strlen(host);
            rq[l++] = 5; rq[l++] = 1; rq[l++] = 0; rq[l++] = 3; rq[l++] = hl;
            memcpy(rq + l, host, hl); l += hl;
            rq[l++] = 0; rq[l++] = 80;
            uint8_t r4[4] = {0};
            if (send_all(fd, rq, l) == 0 && recv_exact(fd, r4, 4) == 0 && r4[0] == 5 && r4[1] == 0) {
                int extra = 0;
                if (r4[3] == 1) extra = 6;
                else if (r4[3] == 4) extra = 18;
                else if (r4[3] == 3) {
                    uint8_t dl = 0;
                    if (recv_exact(fd, &dl, 1) == 0) extra = dl + 2;
                }
                uint8_t tmp[32];
                if (extra > 0 && extra <= (int)sizeof(tmp) && recv_exact(fd, tmp, extra) != 0) extra = -1;
                if (extra >= 0 && send_all(fd, req_origin, (int)strlen(req_origin)) == 0) {
                    int n = read_reply(fd, buf, sizeof(buf));
                    if (n > 0 && http_reply_ok(buf, n) && (strstr(buf, " 204") || strstr(buf, " 200"))) ok = true;
                }
            }
        }
    }
    close(fd);
    if (ok && ms_out) {
        int64_t dt = (esp_timer_get_time() - t0) / 1000;
        *ms_out = (dt < 1) ? 1 : (dt > 65535 ? 65535 : (uint16_t)dt);
    }
    return ok;
}

// ---------------- Descarga y análisis de listas ----------------
typedef struct {
    char line[96];
    uint8_t len;
    uint32_t added;
    bool overflow;
    char cc[2];   // país de la lista que se está descargando
} dl_ctx_t;

static dl_ctx_t s_dl_ctx;

static bool parse_proxy_token(const char *tok, size_t toklen, tb_proxy_rec_t *out) {
    if (toklen == 0 || toklen >= 70) return false;
    char t[72];
    memcpy(t, tok, toklen);
    t[toklen] = '\0';
    uint8_t ty = 0;
    char *p = t;
    if (strncasecmp(p, "http://", 7) == 0) p += 7;
    else if (strncasecmp(p, "https://", 8) == 0) p += 8;
    else if (strncasecmp(p, "socks5://", 9) == 0) { ty = 1; p += 9; }
    else if (strncasecmp(p, "socks5h://", 10) == 0) { ty = 1; p += 10; }
    else if (strncasecmp(p, "socks4", 6) == 0) return false;
    char *at = strrchr(p, '@');
    if (at) p = at + 1;

    unsigned a, b, c, d, po;
    char sep = 0;
    int used = 0;
    if (sscanf(p, "%u.%u.%u.%u%c%u%n", &a, &b, &c, &d, &sep, &po, &used) != 6) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255 || po < 1 || po > 65535) return false;
    if (sep != ':' && sep != ',') return false;
    char tail = p[used];
    if (tail != '\0' && tail != ',' && tail != ':' && tail != ' ' && tail != '\t') return false;

    memset(out, 0, sizeof(*out));
    out->ip = (uint32_t)a | ((uint32_t)b << 8) | ((uint32_t)c << 16) | ((uint32_t)d << 24);
    out->port = (uint16_t)po;
    out->type = ty;
    return true;
}

static void dl_feed(dl_ctx_t *c, const char *data, int n) {
    for (int i = 0; i < n; i++) {
        char ch = data[i];
        if (ch == '\n' || ch == '\r') {
            c->line[c->len] = '\0';
            if (c->len) {
                // Puede haber varios proxies por línea separados por espacios
                char *p = c->line;
                while (*p) {
                    while (*p == ' ' || *p == '\t') p++;
                    if (!*p) break;
                    char *e = p;
                    while (*e && *e != ' ' && *e != '\t') e++;
                    size_t tl = (size_t)(e - p);
                    tb_proxy_rec_t rec;
                    if (parse_proxy_token(p, tl, &rec)) {
                        rec.cc[0] = c->cc[0];
                        rec.cc[1] = c->cc[1];
                        if (s_count < TB_PROXY_MAX) {
                            s_list[s_count++] = rec;
                            c->added++;
                        } else {
                            c->overflow = true;
                        }
                    }
                    p = e;
                }
            }
            c->len = 0;
        } else if (ch == '#') {
            // Comentario hasta fin de línea: ignorar el resto
            c->len = 0;
            while (i + 1 < n && data[i + 1] != '\n') i++;
        } else if (c->len < sizeof(c->line) - 1) {
            c->line[c->len++] = ch;
        }
    }
}

static esp_err_t dl_http_event(esp_http_client_event_t *evt) {
    if (evt->event_id == HTTP_EVENT_ON_DATA && evt->data && evt->data_len > 0 && evt->user_data) {
        dl_feed((dl_ctx_t *)evt->user_data, (const char *)evt->data, evt->data_len);
    }
    return ESP_OK;
}

static int rec_cmp(const void *pa, const void *pb) {
    const tb_proxy_rec_t *a = (const tb_proxy_rec_t *)pa;
    const tb_proxy_rec_t *b = (const tb_proxy_rec_t *)pb;
    if (a->ip != b->ip) return (a->ip < b->ip) ? -1 : 1;
    if (a->port != b->port) return (a->port < b->port) ? -1 : 1;
    return (int)a->type - (int)b->type;
}

static void compact_and_sort(void) {
    if (s_count > 1) qsort(s_list, s_count, sizeof(tb_proxy_rec_t), rec_cmp);
    uint16_t w = 0;
    for (uint16_t i = 0; i < s_count; i++) {
        if (w > 0 && s_list[i].ip == s_list[w - 1].ip && s_list[i].port == s_list[w - 1].port &&
            s_list[i].type == s_list[w - 1].type) {
            if (s_list[i].alive && !s_list[w - 1].alive) s_list[w - 1] = s_list[i];
            continue;
        }
        s_list[w++] = s_list[i];
    }
    s_count = w;
}

static void dl_task(void *arg) {
    (void)arg;
    s_op = 1;
    s_op_done = 0;
    s_op_total = 0;
    s_op_added = 0;
    s_op_err = false;
    copy_cap(s_op_msg, sizeof(s_op_msg), "Descargando lista...");

    // TLS valida certificados con la hora del equipo: esperar a que SNTP sincronice
    for (int w = 0; w < 30 && time(NULL) < 1700000000; w++) vTaskDelay(pdMS_TO_TICKS(1000));

    uint16_t old_count = s_count;
    dl_ctx_t *c = &s_dl_ctx;
    memset(c, 0, sizeof(*c));
    c->cc[0] = s_dl_cc[0];
    c->cc[1] = s_dl_cc[1];

    esp_http_client_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.url = s_dl_url;
    cfg.timeout_ms = 15000;
    cfg.event_handler = dl_http_event;
    cfg.user_data = c;
    cfg.crt_bundle_attach = esp_crt_bundle_attach;

    esp_http_client_handle_t cl = NULL;
    esp_err_t err = ESP_FAIL;
    int status = 0;
    // Reintentos: el handshake TLS puede fallar de forma intermitente por memoria
    for (int att = 0; att < 3; att++) {
        s_count = old_count;
        c->len = 0;
        c->added = 0;
        c->overflow = false;
        cl = esp_http_client_init(&cfg);
        if (!cl) break;
        err = esp_http_client_perform(cl);
        status = esp_http_client_get_status_code(cl);
        esp_http_client_cleanup(cl);
        if (err == ESP_OK && status >= 200 && status < 300) break;
        ESP_LOGW(TAG, "descarga intento %d: HTTP %d (%s)", att + 1, status, esp_err_to_name(err));
        vTaskDelay(pdMS_TO_TICKS(800));
    }
    if (err != ESP_OK || status < 200 || status >= 300) {
        s_count = old_count;
        s_op_err = true;
        snprintf(s_op_msg, sizeof(s_op_msg), "Error HTTP %d (%s)", status, esp_err_to_name(err));
    } else {
        // Procesar última línea pendiente
        if (c->len) {
            c->line[c->len] = '\n';
            c->len++;
            dl_feed(c, "\n", 1);
        }
        compact_and_sort();
        s_op_added = (s_count > old_count) ? (s_count - old_count) : 0;
        if (s_count > TB_PROXY_MAX) s_count = TB_PROXY_MAX;
        save_file();
        s_flags_dirty = false;
        snprintf(s_op_msg, sizeof(s_op_msg), "Lista: %u proxies (+%u nuevos)%s",
                 (unsigned)s_count, (unsigned)s_op_added, c->overflow ? " (tope alcanzado)" : "");
        ESP_LOGW(TAG, "%s", s_op_msg);
    }
    s_op = 0;
    s_busy = false;
    vTaskDelete(NULL);
}

// ---------------- Prueba de proxies (uno o lote) ----------------
static void test_task(void *arg) {
    (void)arg;
    s_op = 2;
    s_op_done = 0;
    s_op_err = false;
    int idx = s_test_idx;

    if (s_count == 0) {
        s_op_total = 0;
        s_op_err = true;
        copy_cap(s_op_msg, sizeof(s_op_msg), "Lista vacía: descarga una lista primero");
    } else if (idx >= 0) {
        s_op_total = 1;
        if (idx < s_count) {
            uint16_t ms = 0;
            bool ok = probe_one(&s_list[idx], &ms);
            s_list[idx].alive = ok ? 1 : 0;
            s_list[idx].ms = ok ? ms : 0;
            if (ok) s_list[idx].fails = 0; else if (s_list[idx].fails < 255) s_list[idx].fails++;
        }
        s_op_done = 1;
        s_flags_dirty = true;
        copy_cap(s_op_msg, sizeof(s_op_msg), "Prueba individual terminada");
    } else {
        int total = TB_PROXY_BATCH;
        if (total > s_count) total = s_count;
        s_op_total = (uint32_t)total;
        int start = s_test_cursor;
        if (start >= s_count) start = 0;
        for (int i = 0; i < total; i++) {
            int k = start + i;
            if (k >= s_count) k -= s_count;
            uint16_t ms = 0;
            bool ok = probe_one(&s_list[k], &ms);
            s_list[k].alive = ok ? 1 : 0;
            s_list[k].ms = ok ? ms : 0;
            if (ok) s_list[k].fails = 0; else if (s_list[k].fails < 255) s_list[k].fails++;
            s_op_done = (uint32_t)(i + 1);
            vTaskDelay(1);
        }
        s_test_cursor = (uint16_t)((start + total) % s_count);
        s_flags_dirty = true;
        snprintf(s_op_msg, sizeof(s_op_msg), "Lote probado: %d proxies", total);
    }
    if (s_flags_dirty) { save_file(); s_flags_dirty = false; }
    s_op = 0;
    s_busy = false;
    vTaskDelete(NULL);
}

// ---------------- Proxy local HTTP (para clientes del AP) ----------------
#define PROXY_REQ_CAP   1600
#define PROXY_ALT_CAP   1760
#define PROXY_BUF_CAP   1024
#define PROXY_WORKERS   2

static volatile uint16_t s_port = 0;
static volatile bool s_srv_ok = false;
static QueueHandle_t s_q = NULL;
static StaticQueue_t s_q_struct;
static uint8_t s_q_storage[4 * sizeof(int)];

static char s_req[PROXY_WORKERS][PROXY_REQ_CAP];
static char s_abs[PROXY_WORKERS][PROXY_ALT_CAP];
static char s_orig[PROXY_WORKERS][PROXY_ALT_CAP];
static char s_rb1[PROXY_WORKERS][PROXY_BUF_CAP];
static char s_rb2[PROXY_WORKERS][PROXY_BUF_CAP];

static bool parse_hostport(const char *s, char *host, size_t hcap, uint16_t *port, uint16_t defport) {
    size_t len = strlen(s);
    if (len == 0 || len >= 300) return false;
    const char *colon = strrchr(s, ':');
    const char *first = strchr(s, ':');
    if (colon && first != colon) return false; // IPv6 no soportado
    size_t hl = colon ? (size_t)(colon - s) : len;
    if (hl == 0 || hl >= hcap) return false;
    for (size_t i = 0; i < hl; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch <= 0x20 || ch >= 0x7f || ch == '/' || ch == '\\' || ch == '@' || ch == ',' || ch == '?') return false;
    }
    memcpy(host, s, hl);
    host[hl] = '\0';
    unsigned long p = defport;
    if (colon) {
        char *end = NULL;
        p = strtoul(colon + 1, &end, 10);
        if (!end || *end || p < 1 || p > 65535 || colon[1] == '\0') return false;
    }
    *port = (uint16_t)p;
    return true;
}

static bool find_host_header(const char *headers, char *host, size_t hcap, uint16_t *port) {
    const char *p = headers;
    while (*p) {
        const char *e = strstr(p, "\r\n");
        if (!e) e = p + strlen(p);
        if ((e - p) > 5 && strncasecmp(p, "host:", 5) == 0) {
            const char *v = p + 5;
            while (v < e && (*v == ' ' || *v == '\t')) v++;
            char hv[260];
            int n = (int)(e - v);
            if (n <= 0 || n >= (int)sizeof(hv)) return false;
            memcpy(hv, v, (size_t)n);
            hv[n] = '\0';
            return parse_hostport(hv, host, hcap, port, 80);
        }
        if (!*e) break;
        p = e + 2;
    }
    return false;
}

static bool http_connect_req(int fd, const char *host, uint16_t port) {
    char rq[360];
    int n = snprintf(rq, sizeof(rq),
                     "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\nProxy-Connection: Keep-Alive\r\n\r\n",
                     host, (unsigned)port, host, (unsigned)port);
    if (n <= 0 || n >= (int)sizeof(rq)) return false;
    if (send_all(fd, rq, n) != 0) return false;
    char rb[256];
    int got = read_reply(fd, rb, sizeof(rb));
    return got > 0 && strstr(rb, " 200") != NULL;
}

static bool socks5_connect_req(int fd, const char *host, uint16_t port) {
    uint8_t g[3] = {5, 1, 0};
    uint8_t rep[2] = {0, 0};
    if (send_all(fd, g, 3) != 0) return false;
    if (recv_exact(fd, rep, 2) != 0 || rep[0] != 5 || rep[1] != 0) return false;
    int hl = (int)strlen(host);
    if (hl < 1 || hl > 255) return false;
    uint8_t rq[300];
    int l = 0;
    rq[l++] = 5; rq[l++] = 1; rq[l++] = 0; rq[l++] = 3; rq[l++] = (uint8_t)hl;
    memcpy(rq + l, host, (size_t)hl); l += hl;
    rq[l++] = (uint8_t)((port >> 8) & 0xFF);
    rq[l++] = (uint8_t)(port & 0xFF);
    if (send_all(fd, rq, l) != 0) return false;
    uint8_t r4[4];
    if (recv_exact(fd, r4, 4) != 0 || r4[0] != 5 || r4[1] != 0) return false;
    int extra = 0;
    if (r4[3] == 1) extra = 6;
    else if (r4[3] == 4) extra = 18;
    else if (r4[3] == 3) {
        uint8_t dl = 0;
        if (recv_exact(fd, &dl, 1) != 0) return false;
        extra = dl + 2;
    } else return false;
    uint8_t tmp[32];
    if (extra > (int)sizeof(tmp)) return false;
    if (recv_exact(fd, tmp, extra) != 0) return false;
    return true;
}

// Retransmite bytes en ambos sentidos hasta cierre o 60 s de inactividad.
// Devuelve los bytes totales retransmitidos (0 si no llegó nada).
static int relay_bidir(int a, int b, char *ba, char *bb, int cap) {
    bool a_open = true, b_open = true;
    int total = 0;
    int64_t last = esp_timer_get_time();
    while (a_open || b_open) {
        fd_set rf;
        FD_ZERO(&rf);
        int maxfd = -1;
        if (a_open) { FD_SET(a, &rf); if (a > maxfd) maxfd = a; }
        if (b_open) { FD_SET(b, &rf); if (b > maxfd) maxfd = b; }
        if (maxfd < 0) break;
        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        int r = select(maxfd + 1, &rf, NULL, NULL, &tv);
        if (r < 0) break;
        if (r == 0) {
            if ((esp_timer_get_time() - last) > 60LL * 1000000LL) break;
            continue;
        }
        if (a_open && FD_ISSET(a, &rf)) {
            int n = recv(a, ba, cap, 0);
            if (n <= 0) {
                a_open = false;
                shutdown(b, SHUT_WR);
            } else {
                if (send_all(b, ba, n) != 0) break;
                total += n;
                last = esp_timer_get_time();
            }
        }
        if (b_open && FD_ISSET(b, &rf)) {
            int n = recv(b, bb, cap, 0);
            if (n <= 0) {
                b_open = false;
                shutdown(a, SHUT_WR);
            } else {
                if (send_all(a, bb, n) != 0) break;
                total += n;
                last = esp_timer_get_time();
            }
        }
    }
    return total;
}

static void send_simple(int cfd, const char *status, const char *msg) {
    char out[160];
    int n = snprintf(out, sizeof(out),
                     "HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                     status, (unsigned)strlen(msg), msg);
    if (n > 0) (void)send_all(cfd, out, n);
}

static bool peer_allowed(int cfd) {
    struct sockaddr_in peer;
    socklen_t pl = sizeof(peer);
    if (getpeername(cfd, (struct sockaddr *)&peer, &pl) != 0 || peer.sin_family != AF_INET) return false;
    const uint8_t *pb = (const uint8_t *)&peer.sin_addr.s_addr;
    if (pb[0] == 127) return s_mode != 0; // loopback del propio equipo (autoprueba)
    if (pb[0] == 192 && pb[1] == 168 && pb[2] == 4) {
        if (pb[3] == 1) return s_mode != 0; // conexión local (autoprueba)
        if (s_mode == 0) return false;
        return tb_portal_is_ip_authed(peer.sin_addr.s_addr);
    }
    return false;
}

typedef struct {
    char method[8];
    char host[256];
    char path[768];
    uint16_t port;
    bool is_connect;
    bool abs_form;
} px_req_t;

static void proxy_handle_client(int cfd, int slot) {
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (!peer_allowed(cfd)) {
        send_simple(cfd, "403 Forbidden", "Proxy no disponible para este cliente");
        close(cfd);
        return;
    }

    char *req = s_req[slot];
    int total = 0;
    while (total < PROXY_REQ_CAP - 1) {
        int r = recv(cfd, req + total, PROXY_REQ_CAP - 1 - total, 0);
        if (r <= 0) break;
        total += r;
        req[total] = '\0';
        if (strstr(req, "\r\n\r\n")) break;
    }
    if (total < 16 || !strstr(req, "\r\n\r\n")) {
        close(cfd);
        return;
    }

    char *le = strstr(req, "\r\n");
    if (!le) { close(cfd); return; }
    int ll = (int)(le - req);
    if (ll > 600) { close(cfd); return; }
    char line[608];
    memcpy(line, req, (size_t)ll);
    line[ll] = '\0';

    px_req_t ri;
    memset(&ri, 0, sizeof(ri));
    char target[512];
    if (sscanf(line, "%7s %511s", ri.method, target) != 2) {
        send_simple(cfd, "400 Bad Request", "Peticion invalida");
        close(cfd);
        return;
    }
    const char *headers = le + 2;
    ri.is_connect = (strcasecmp(ri.method, "CONNECT") == 0);
    bool target_ok = false;

    if (ri.is_connect) {
        target_ok = parse_hostport(target, ri.host, sizeof(ri.host), &ri.port, 443);
    } else if (strncasecmp(target, "http://", 7) == 0 || strncasecmp(target, "https://", 8) == 0) {
        bool tls_form = (strncasecmp(target, "https://", 8) == 0);
        ri.abs_form = true;
        const char *rest = target + (tls_form ? 8 : 7);
        const char *slash = strchr(rest, '/');
        char hp[300];
        if (slash) {
            size_t hl = (size_t)(slash - rest);
            if (hl == 0 || hl >= sizeof(hp)) { close(cfd); return; }
            memcpy(hp, rest, hl);
            hp[hl] = '\0';
            copy_cap(ri.path, sizeof(ri.path), slash);
        } else {
            copy_cap(hp, sizeof(hp), rest);
            copy_cap(ri.path, sizeof(ri.path), "/");
        }
        target_ok = parse_hostport(hp, ri.host, sizeof(ri.host), &ri.port, tls_form ? 443 : 80);
    } else if (target[0] == '/') {
        copy_cap(ri.path, sizeof(ri.path), target);
        target_ok = find_host_header(headers, ri.host, sizeof(ri.host), &ri.port);
    }
    if (!target_ok || ri.path[0] == '\0') {
        send_simple(cfd, "400 Bad Request", "Destino invalido");
        close(cfd);
        return;
    }

    // Construir petición en forma origen (túnel) y forma absoluta (proxy HTTP directo)
    char *origb = s_orig[slot];
    char *absb = s_abs[slot];
    if (!ri.is_connect) {
        int n1 = snprintf(origb, PROXY_ALT_CAP, "%s %s HTTP/1.1\r\n%s", ri.method, ri.path, headers);
        if (n1 <= 0 || n1 >= PROXY_ALT_CAP) { send_simple(cfd, "414 URI Too Long", "Cabecera demasiado larga"); close(cfd); return; }
        if (ri.port == 80) {
            snprintf(absb, PROXY_ALT_CAP, "%s http://%s%s HTTP/1.1\r\n%s", ri.method, ri.host, ri.path, headers);
        } else {
            snprintf(absb, PROXY_ALT_CAP, "%s http://%s:%u%s HTTP/1.1\r\n%s", ri.method, ri.host, (unsigned)ri.port, ri.path, headers);
        }
    }

    int skip = -1;
    bool done = false;
    for (int attempt = 0; attempt < 3 && !done; attempt++) {
        int pidx = pick_proxy(skip);
        if (pidx < 0) break;
        skip = pidx;
        int tfd = tcp_connect_to(s_list[pidx].ip, s_list[pidx].port, 4000);
        if (tfd < 0) { mark_failed(pidx); continue; }

        if (!ri.is_connect && s_list[pidx].type == 0) {
            // Proxy HTTP: reenviar la petición tal cual (forma absoluta)
            const char *out = ri.abs_form ? req : absb;
            int outlen = ri.abs_form ? total : (int)strlen(absb);
            if (send_all(tfd, out, outlen) != 0) {
                close(tfd);
                mark_failed(pidx);
                continue;
            }
            int moved = relay_bidir(cfd, tfd, s_rb1[slot], s_rb2[slot], PROXY_BUF_CAP);
            close(tfd);
            if (moved > 0) done = true;
            else mark_failed(pidx);
            continue;
        }

        // Túnel a través del proxy (CONNECT o SOCKS5)
        bool tun_ok = (s_list[pidx].type == 0) ? http_connect_req(tfd, ri.host, ri.port)
                                               : socks5_connect_req(tfd, ri.host, ri.port);
        if (!tun_ok) {
            close(tfd);
            mark_failed(pidx);
            continue;
        }
        if (ri.is_connect) {
            static const char ok_msg[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
            if (send_all(cfd, ok_msg, (int)(sizeof(ok_msg) - 1)) != 0) {
                close(tfd);
                done = true;
                break;
            }
        } else {
            if (send_all(tfd, origb, (int)strlen(origb)) != 0) {
                close(tfd);
                mark_failed(pidx);
                continue;
            }
        }
        (void)relay_bidir(cfd, tfd, s_rb1[slot], s_rb2[slot], PROXY_BUF_CAP);
        close(tfd);
        done = true;
    }

    if (!done) send_simple(cfd, "502 Bad Gateway", "Sin proxy activo o proxy caido");
    close(cfd);
    if (s_flags_dirty) { save_file(); s_flags_dirty = false; }
}

static void proxy_worker_task(void *arg) {
    int slot = (int)(intptr_t)arg;
    for (;;) {
        int cfd = -1;
        if (xQueueReceive(s_q, &cfd, portMAX_DELAY) == pdTRUE && cfd >= 0) {
            proxy_handle_client(cfd, slot);
        }
    }
}

static void proxy_accept_task(void *arg) {
    int lfd = (int)(intptr_t)arg;
    for (;;) {
        struct sockaddr_in cli;
        socklen_t cl = sizeof(cli);
        int cfd = accept(lfd, (struct sockaddr *)&cli, &cl);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            vTaskDelay(pdMS_TO_TICKS(200));
            continue;
        }
        // Cola llena: rechazar sin bloquear al aceptador
        if (xQueueSend(s_q, &cfd, 0) != pdTRUE) {
            send_simple(cfd, "503 Service Unavailable", "Proxy ocupado");
            close(cfd);
        }
    }
}

esp_err_t tb_proxy_server_start(uint16_t port) {
    s_port = port;
    s_srv_ok = false;
    if (port == 0) {
        ESP_LOGW(TAG, "proxy local desactivado (puerto 0)");
        return ESP_OK;
    }
    if (!s_q) {
        s_q = xQueueCreateStatic(4, sizeof(int), s_q_storage, &s_q_struct);
    }
    int lfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lfd < 0) return ESP_FAIL;
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(port);
    if (bind(lfd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        ESP_LOGE(TAG, "no se pudo abrir proxy local en puerto %u", (unsigned)port);
        return ESP_FAIL;
    }
    if (xTaskCreate(proxy_accept_task, "tb_pxacc", 3072, (void *)(intptr_t)lfd, 3, NULL) != pdPASS ||
        xTaskCreate(proxy_worker_task, "tb_px0", 6144, (void *)0, 3, NULL) != pdPASS ||
        xTaskCreate(proxy_worker_task, "tb_px1", 6144, (void *)1, 3, NULL) != pdPASS) {
        close(lfd);
        return ESP_FAIL;
    }
    s_srv_ok = true;
    ESP_LOGW(TAG, "proxy HTTP local escuchando en 0.0.0.0:%u", (unsigned)port);
    return ESP_OK;
}

bool tb_proxy_server_ready(void) { return s_srv_ok; }
uint16_t tb_proxy_port(void) { return s_port; }

// ---------------- Autoprueba de extremo a extremo (dispositivo -> proxy local -> proxy activo) ----------------
static void selftest_task(void *arg) {
    (void)arg;
    s_op = 3;
    s_st_done = false;
    s_st_ok = false;
    s_st_ms = 0;
    s_st_err[0] = '\0';

    uint16_t port = s_port;
    if (!s_srv_ok || port == 0) {
        copy_cap(s_st_err, sizeof(s_st_err), "proxy local desactivado");
    } else if (s_mode == 0) {
        copy_cap(s_st_err, sizeof(s_st_err), "proxy apagado");
    } else if (tb_proxy_active_idx() < 0) {
        copy_cap(s_st_err, sizeof(s_st_err), "sin proxy vivo (prueba la lista)");
    } else {
        int64_t t0 = esp_timer_get_time();
        int fd = tcp_connect_to(inet_addr("127.0.0.1"), port, 4000);
        if (fd < 0) {
            copy_cap(s_st_err, sizeof(s_st_err), "no conecta al proxy local");
        } else {
            static const char rq[] =
                "GET http://connectivitycheck.gstatic.com/generate_204 HTTP/1.1\r\n"
                "Host: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n";
            if (send_all(fd, rq, (int)strlen(rq)) != 0) {
                copy_cap(s_st_err, sizeof(s_st_err), "error enviando prueba");
            } else {
                char buf[512];
                int n = 0;
                int64_t limit = esp_timer_get_time() + 15000000LL;
                while (n < (int)sizeof(buf) - 1 && esp_timer_get_time() < limit) {
                    int r = recv(fd, buf + n, sizeof(buf) - 1 - n, 0);
                    if (r <= 0) break;
                    n += r;
                    buf[n] = '\0';
                    if (strstr(buf, "\r\n\r\n")) break;
                }
                if (n > 0) buf[n] = '\0';
                if (n > 0 && strncmp(buf, "HTTP/", 5) == 0 && strstr(buf, " 204")) {
                    s_st_ok = true;
                    int64_t dt = (esp_timer_get_time() - t0) / 1000;
                    s_st_ms = (int)dt;
                } else {
                    snprintf(s_st_err, sizeof(s_st_err), "respuesta invalida (%d bytes)", n);
                }
            }
            close(fd);
        }
    }
    s_st_done = true;
    s_op = 0;
    s_busy = false;
    vTaskDelete(NULL);
}

// ---------------- Arranque de operaciones ----------------
static bool start_op(TaskFunction_t fn, uint32_t stack) {
    if (s_busy || !s_task_ready) return false;
    s_busy = true;
    if (xTaskCreate(fn, "tb_pxop", stack, NULL, 1, NULL) != pdPASS) {
        s_busy = false;
        return false;
    }
    return true;
}

bool tb_proxy_download_start(const char *url, const char *cc) {
    if (!url || !url[0]) return false;
    if (strncasecmp(url, "http://", 7) != 0 && strncasecmp(url, "https://", 8) != 0) return false;
    static char tmp[160]; // copia antes de lanzar la tarea
    copy_cap(tmp, sizeof(tmp), url);
    if (s_busy) return false;
    copy_cap(s_dl_url, sizeof(s_dl_url), tmp);
    cc_norm(cc, s_dl_cc);
    if (!start_op(dl_task, 6144)) {
        copy_cap(s_op_msg, sizeof(s_op_msg), "ocupado");
        return false;
    }
    return true;
}

bool tb_proxy_test_start(int idx) {
    if (s_busy) return false;
    s_test_idx = idx;
    if (!start_op(test_task, 4096)) return false;
    return true;
}

bool tb_proxy_selftest_start(void) {
    if (s_busy) return false;
    s_st_done = false;
    if (!start_op(selftest_task, 4096)) return false;
    return true;
}

// ---------------- JSON para el panel ----------------
int tb_proxy_json(char *out, size_t cap, int off, int lim, bool only_alive) {
    if (!out || cap < 32) return 0;
    if (off < 0) off = 0;
    if (lim < 1) lim = 20;
    if (lim > 64) lim = 64;
    size_t pos = 0;
    out[pos++] = '[';
    int shown = 0;
    for (int i = 0; i < s_count && shown < lim; i++) {
        if (only_alive && !s_list[i].alive) continue;
        if (off > 0) { off--; continue; }
        char ip[20];
        rec_format_ip(s_list[i].ip, ip, sizeof(ip));
        char cc[3] = "";
        if (s_list[i].cc[0] && s_list[i].cc[1]) {
            cc[0] = s_list[i].cc[0];
            cc[1] = s_list[i].cc[1];
        }
        int n = snprintf(out + pos, cap - pos,
                         "%s{\"i\":%d,\"ip\":\"%s\",\"p\":%u,\"t\":%u,\"a\":%u,\"ms\":%u,\"f\":%u,\"cc\":\"%s\"}",
                         shown ? "," : "", i, ip, (unsigned)s_list[i].port, (unsigned)s_list[i].type,
                         (unsigned)s_list[i].alive, (unsigned)s_list[i].ms, (unsigned)s_list[i].fails, cc);
        if (n <= 0 || pos + (size_t)n >= cap - 2) break;
        pos += (size_t)n;
        shown++;
    }
    out[pos++] = ']';
    out[pos] = '\0';
    return (int)pos;
}

int tb_proxy_status_json(char *out, size_t cap) {
    if (!out || cap < 64) return 0;
    char msg[160];
    size_t mo = 0;
    msg[mo++] = '"';
    for (const char *p = s_op_msg; *p && mo + 8 < sizeof(msg); p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') { msg[mo++] = '\\'; msg[mo++] = (char)c; }
        else if (c >= 0x20) msg[mo++] = (char)c;
    }
    msg[mo++] = '"';
    msg[mo] = '\0';
    char serr[100];
    size_t eo = 0;
    serr[eo++] = '"';
    for (const char *p = s_st_err; *p && eo + 8 < sizeof(serr); p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') { serr[eo++] = '\\'; serr[eo++] = (char)c; }
        else if (c >= 0x20) serr[eo++] = (char)c;
    }
    serr[eo++] = '"';
    serr[eo] = '\0';
    char acc[3] = "";
    uint16_t ams = 0;
    int aidx = tb_proxy_active_idx();
    if (aidx >= 0) {
        acc[0] = s_list[aidx].cc[0];
        acc[1] = s_list[aidx].cc[1];
        ams = s_list[aidx].ms;
    }
    int n = snprintf(out, cap,
        "{\"n\":%d,\"alive\":%d,\"mode\":%u,\"sel\":%u,\"act\":%d,\"port\":%u,\"srv\":%u,"
        "\"acc\":\"%s\",\"ams\":%u,"
        "\"op\":%u,\"done\":%u,\"total\":%u,\"added\":%u,\"err\":%s,\"msg\":%s,"
        "\"st_done\":%u,\"st_ok\":%u,\"st_ms\":%d,\"st_err\":%s}",
        (int)s_count, tb_proxy_alive_count(), (unsigned)s_mode, (unsigned)s_sel, tb_proxy_active_idx(),
        (unsigned)s_port, s_srv_ok ? 1u : 0u, acc, (unsigned)ams,
        (unsigned)s_op, (unsigned)s_op_done, (unsigned)s_op_total, (unsigned)s_op_added,
        s_op_err ? "true" : "false", msg,
        s_st_done ? 1u : 0u, s_st_ok ? 1u : 0u, s_st_ms, serr);
    if (n < 0 || (size_t)n >= cap) n = (int)cap - 1;
    return n;
}
