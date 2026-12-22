# AGENTS.md · techbridge-repeater (Node-Zero Lite)

**LEE PRIMERO `../docs/MANUAL_DESARROLLADOR_PLACA_B_NODE_ZERO_LITE.html` (y `MANUAL_DESARROLLADOR.html`) Y ACTUALÍZALO CON CADA CAMBIO. Es obligatorio.**

Reglas para cualquier IA o desarrollador que trabaje en este proyecto:

1. Antes de tocar código, lee `../docs/MANUAL_DESARROLLADOR_PLACA_B_NODE_ZERO_LITE.html` (arquitectura, NVS, API, panel, LED RGB, APK, memoria y convenciones).
2. **Cada vez que modifiques un módulo, ruta, tarea, clave NVS, pestaña del panel o cifra de memoria, actualiza `../docs/MANUAL_DESARROLLADOR_PLACA_B_NODE_ZERO_LITE.html` antes de dar la tarea por terminada.**
3. Compila con `subst Z: "c:\Users\Home\Desktop\ESP32 S3"` y `pio run -j 1` (evita errores de espacio en ruta y `cc1plus.exe` OOM), flashea en `COM5` y verifica en la placa real antes de decir «verificado».
5. Anota cada cambio y sus pruebas en `docs/PLAN_PRODUCTO_COMERCIAL.md`.
6. Sube `TB_FW_VERSION` en `src/version.h` ante cualquier cambio funcional.
7. Todo en español: comentarios, mensajes de UI y documentación. Identificadores en `tb_*`/snake_case.
8. Este firmware es deliberadamente pequeño: `-Os`, buffers estáticos, cero `malloc` en rutas calientes. Si añades memoria, justifícala y documenta el coste.

Si el manual y el código no coinciden, se considera un error: corrige el manual antes de continuar.
