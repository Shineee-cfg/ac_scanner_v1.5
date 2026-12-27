# Historial de cambios

## 1.6

### Nuevo
- Monitor por polling: `--monitor`, `--monitor-addr`, `--monitor-type`, `--monitor-changes`,
  `--monitor-timeout`.
- Detección de disparos por munición: `--monitor-ammo` con `--off-ammo`.
- `--version`, pruebas en `tests/` y este historial.

### Decisiones sobre el monitor
- En `--monitor-ammo` no hay tope de cambios por defecto (con 20 se paraba antes de ver una recarga).
- Si el puntero a localplayer cambia, se toma una nueva referencia en vez de seguir leyendo el viejo.
- Tiempos con `QueryPerformanceCounter` y espera de alta resolución.
- `--monitor-changes 0 --monitor-timeout 0` vigila hasta Ctrl+C.
- `--monitor-addr 0x0` se admite y falla al leer con un mensaje.

### Corregido
- Los escáneres ya no descartan un bloque entero cuando falla la lectura de una página.
- Se encuentran coincidencias que cruzan dos regiones contiguas.
- Se rechazan entradas como `--5`, `0x0x10`, `--scan-f32 ""` o un `--scan-i32` que no cabe en 32 bits.
- Los valores fuera de rango explican cuál es el rango admitido; un error ya no vuelca toda la ayuda.
- El ejemplo de `--chain` de la ayuda ahora lee la vida (`--chain 17E0A8 EC`).

### Interno
- Un único recorrido por bloques (`core/walk`, `ForEachChunk`) para escáner, view matrix y referencias.
- `Config` pasa a `features/config.hpp`.

## 1.5
- División del `main.cpp` monolítico en módulos.
- `FindXrefs` ya no devuelve `maxResults + 1` referencias.
- `--scan-f32` rechaza un valor no numérico.
- `--inspect` junto con `--skip-inspect` es un error.
