# Node-Zero Lite · firmware ESP32-S3

Firmware en C (ESP-IDF puro, `-Os`, sin `malloc` en rutas calientes) para un **ESP32-S3** que funciona como
**repetidor Wi-Fi con portal cautivo comercial**:

- AP + STA con NAPT (lwIP) y failover entre redes guardadas, incluida conexión automática a redes abiertas (opcional).
- Portal cautivo con marca blanca, vouchers, horario comercial, términos, leads y bloqueo de anuncios por DNS.
- Firewall IPv4 dentro de lwIP: portal real, aislamiento de la LAN y límite de banda por cliente.
- Panel web completo (`/admin`) con modo Simple/Técnico y asistente de configuración.
- Servidor proxy HTTP local opcional para los clientes del AP, con lista de proxies gratuitos gestionable.
- LED RGB de estado (semáforo de Internet) y botón BOOT de recuperación / reset de fábrica.
- OTA HTTPS con rollback.

## Documentación

- **`MANUAL_DESARROLLADOR.html`** → manual técnico completo (28 secciones). **Debe actualizarse con cada cambio.**
- `AGENTS.md` → reglas para asistentes IA/desarrolladores.

## Compilar y flashear

```powershell
subst Z: "C:\ruta\al\proyecto"
pio run -d Z:\techbridge-repeater -j 2
pio run -d Z:\techbridge-repeater -t upload --upload-port COM5
```

## Placa de referencia

ESP32-S3 (rev v0.2), 16 MB de flash, PSRAM 8 MB. Particiones propias con doble ranura OTA de 3 MB y
partición `storage` SPIFFS de ≈ 9,9 MB para datos.

## Panel web

Edita `tools/web/panel.html` y `tools/web/portal.html`, y regenera `src/web_index.h` con:

```powershell
node tools/web_index_gen.js
```
