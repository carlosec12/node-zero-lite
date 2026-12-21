#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Agente de bolsillo mínimo: chat con un LLM remoto compatible con la API de
// OpenAI (OpenAI, OpenRouter, Google Gemini OpenAI-compat, Groq, etc.).
// Todo con buffers estáticos y sin malloc en la ruta caliente.
// La configuración vive en su propio namespace NVS ("tb_agent"), nunca en el backup.

void tb_agent_start(void);                 // carga la configuración y lanza la tarea
bool tb_agent_ask(const char *msg);         // encola un mensaje (false si ocupado/apagado)
bool tb_agent_models_start(void);           // pide la lista de modelos a la API configurada
int  tb_agent_models_status_json(char *out, size_t cap); // {busy,state,err,models:[...]}
int  tb_agent_status_json(char *out, size_t cap);
int  tb_agent_config_json(char *out, size_t cap); // clave enmascarada (nunca se devuelve)
// Ajustes desde el panel. key vacío = no cambiar; clear_key = borrar la clave.
void tb_agent_apply(const char *on, const char *url, const char *model, const char *key,
                    const char *max_tokens, bool clear_key);

#ifdef __cplusplus
}
#endif
