#include "events.h"
#include "form_utils.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "esp_timer.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

#define TB_MAX_EVENTS 24

typedef struct {
    uint32_t seq;
    uint32_t ts;
    uint8_t  type;
    char     title[40];
    char     detail[96];
} tb_event_item_t;

static tb_event_item_t s_ev[TB_MAX_EVENTS];
static uint32_t s_ev_seq = 0;
static uint8_t  s_ev_head = 0;
static portMUX_TYPE s_ev_mux = portMUX_INITIALIZER_UNLOCKED;

static uint32_t ev_now_ts(void) {
    time_t t = time(NULL);
    if (t > 1700000000) return (uint32_t)t;
    return (uint32_t)(esp_timer_get_time() / 1000000ULL);
}

uint32_t tb_event_push(uint8_t type, const char *title, const char *detail) {
    uint32_t seq;
    taskENTER_CRITICAL(&s_ev_mux);
    s_ev_seq++;
    seq = s_ev_seq;
    tb_event_item_t *it = &s_ev[s_ev_head];
    s_ev_head = (uint8_t)((s_ev_head + 1) % TB_MAX_EVENTS);
    it->seq = seq;
    it->ts = ev_now_ts();
    it->type = type;
    tb_str_copy(it->title, sizeof(it->title), title ? title : "");
    tb_str_copy(it->detail, sizeof(it->detail), detail ? detail : "");
    taskEXIT_CRITICAL(&s_ev_mux);
    return seq;
}

uint32_t tb_event_seq(void) {
    uint32_t seq;
    taskENTER_CRITICAL(&s_ev_mux);
    seq = s_ev_seq;
    taskEXIT_CRITICAL(&s_ev_mux);
    return seq;
}

int tb_events_since_json(uint32_t since_seq, char *out, size_t cap) {
    if (!out || cap < 48) return 0;
    // Copia local rápida bajo spinlock para no bloquear al formatear JSON
    static tb_event_item_t snap[TB_MAX_EVENTS];
    uint32_t latest = 0;
    int count = 0;
    taskENTER_CRITICAL(&s_ev_mux);
    latest = s_ev_seq;
    for (int i = 0; i < TB_MAX_EVENTS; i++) {
        uint8_t idx = (uint8_t)((s_ev_head + i) % TB_MAX_EVENTS);
        if (s_ev[idx].seq != 0 && s_ev[idx].seq > since_seq) {
            snap[count++] = s_ev[idx];
        }
    }
    taskEXIT_CRITICAL(&s_ev_mux);

    static char t_e[160], d_e[320];
    int p = snprintf(out, cap, "{\"seq\":%u,\"events\":[", (unsigned)latest);
    if (p < 0 || (size_t)p >= cap - 4) return 0;
    bool first = true;
    for (int i = 0; i < count; i++) {
        tb_json_escape(snap[i].title, t_e, sizeof(t_e));
        tb_json_escape(snap[i].detail, d_e, sizeof(d_e));
        int n = snprintf(out + p, cap - (size_t)p,
            "%s{\"id\":%u,\"ts\":%u,\"t\":%u,\"ti\":\"%s\",\"de\":\"%s\"}",
            first ? "" : ",",
            (unsigned)snap[i].seq,
            (unsigned)snap[i].ts,
            (unsigned)snap[i].type,
            t_e, d_e);
        if (n <= 0 || (size_t)p + (size_t)n >= cap - 3) break;
        p += n;
        first = false;
    }
    int tail = snprintf(out + p, cap - (size_t)p, "]}");
    if (tail > 0 && (size_t)p + (size_t)tail < cap) p += tail;
    else out[cap - 1] = '\0';
    return p;
}
