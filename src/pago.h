#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Datos de cobro por PagoMóvil que se muestran en el portal.
// No hay pasarela: el cliente paga desde su banco y envía el comprobante por WhatsApp.
typedef struct {
    uint8_t on;
    char phone[16];  // teléfono PagoMóvil
    char id[16];     // cédula o RIF
    char bank[24];   // banco
    char amount[16]; // monto en Bs (texto)
} tb_pago_t;

void tb_pago_load(tb_pago_t *p);
bool tb_pago_save(const tb_pago_t *p);
int  tb_pago_json(const tb_pago_t *p, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
