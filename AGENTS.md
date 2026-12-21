# AGENTS.md · techbridge-repeater (Node-Zero Lite)

**LEE PRIMERO `MANUAL_DESARROLLADOR.html` Y ACTUALÍZALO CON CADA CAMBIO. Es obligatorio.**

Reglas para cualquier IA o desarrollador que trabaje en este proyecto:

1. Antes de tocar código, lee `MANUAL_DESARROLLADOR.html` (arquitectura, NVS, API, panel, memoria y convenciones).
2. **Cada vez que modifiques un módulo, ruta, tarea, clave NVS, pestaña del panel o cifra de memoria, actualiza `MANUAL_DESARROLLADOR.html` antes de dar la tarea por terminada.** Sigue la checklist de su §21.
3. Edita el panel/portal en `tools/web/panel.html` y `tools/web/portal.html`, y regenera con `node tools/web_index_gen.js` (no toques `src/web_index.h` a mano).
4. Compila con PlatformIO (`pio run -j 2`), flashea en COM5 y verifica en la placa real antes de decir «verificado».
5. Anota cada cambio y sus pruebas en `docs/PLAN_PRODUCTO_COMERCIAL.md`.
6. Sube `TB_FW_VERSION` en `src/version.h` ante cualquier cambio funcional.
7. Todo en español: comentarios, mensajes de UI y documentación. Identificadores en `tb_*`/snake_case.
8. Este firmware es deliberadamente pequeño: `-Os`, buffers estáticos, cero `malloc` en rutas calientes. Si añades memoria, justifícala y documenta el coste.

Si el manual y el código no coinciden, se considera un error: corrige el manual antes de continuar.
