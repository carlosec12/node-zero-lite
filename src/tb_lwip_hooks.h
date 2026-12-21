#ifndef TB_LWIP_HOOKS_H
#define TB_LWIP_HOOKS_H

// Hooks lwIP de Node-Zero Lite. Se inyecta en la pila mediante
// -DESP_IDF_LWIP_HOOK_FILENAME="tb_lwip_hooks.h" (ver src/CMakeLists.txt).
// No incluir cabeceras de ESP-IDF aquí: este archivo se compila dentro de lwIP.

// Firewall IPv4 (portal real, aislamiento LAN y límite de banda).
// Devuelve 1 si consume el paquete (el hook libera el pbuf) o 0 para dejarlo pasar.
int tb_fw_ip4_input_hook(void *pbuf, void *netif);

#ifndef LWIP_HOOK_IP4_INPUT
#define LWIP_HOOK_IP4_INPUT(pbuf, inp) tb_fw_ip4_input_hook((void *)(pbuf), (void *)(inp))
#endif

#endif
