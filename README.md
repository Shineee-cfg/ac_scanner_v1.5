# ac_mem_scanner 1.6

Inspector de memoria externo de **solo lectura** para `ac_client.exe` (AssaultCube), pensado para
aprender y diagnosticar en un entorno de prueba local. Abre el proceso únicamente con
`PROCESS_VM_READ | PROCESS_QUERY_INFORMATION`: no escribe memoria, no inyecta y no usa hooks.

Los RVAs y offsets por defecto son orientativos para AssaultCube 1.3.0.2 (32 bits).

## Compilar

MSYS2 / MinGW-w64 (PowerShell, desde la raíz del proyecto):

```powershell
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
g++ -std=c++17 -O2 -Wall -Wextra -static -Isrc src/main.cpp src/cli/args.cpp src/core/*.cpp src/platform/*.cpp src/features/*.cpp -o ac_mem_scanner.exe
```

CMake: `cmake -S . -B build && cmake --build build --config Release`

## Uso

```text
ac_mem_scanner.exe                                   # localplayer y entitylist
ac_mem_scanner.exe --vm-scan --vm-diff 5000          # buscar la view matrix
ac_mem_scanner.exe --chain 17E0A8 EC                 # vida del localplayer
ac_mem_scanner.exe --scan-i32 100                    # escáner genérico
ac_mem_scanner.exe --monitor 17E0A8 100 --monitor-type ptr
ac_mem_scanner.exe --monitor-ammo 50 --off-ammo 0x<offset>
ac_mem_scanner.exe --help                            # todas las opciones
```

## Encontrar el offset de munición

1. Ejecuta `ac_mem_scanner.exe` y anota la dirección de `localplayer`.
2. Con, por ejemplo, 17 balas en el cargador: `--scan-i32 17 --max-results 100000`.
3. Busca un resultado entre `localplayer` y `localplayer + 0x400`.
4. Confírmalo disparando: `--monitor-addr <dirección> 50`.
5. El offset es `dirección - localplayer`.

Debe apuntar al **cargador** del arma activa. Si apunta a la munición de reserva, una recarga
aparecerá como `SHOT`.

## Pruebas

No necesitan el juego:

```powershell
g++ -std=c++17 -static -Isrc tests/test_core.cpp src/cli/args.cpp src/core/*.cpp src/platform/*.cpp src/features/*.cpp -o tests.exe
.\tests.exe
```

## Limitaciones

- `--monitor-ammo` deduce los disparos de que la munición baje; no distingue armas.
- Cada hallazgo de `--rd*` vuelve a recorrer el ámbito para buscar referencias: con
  `--scope all` puede tardar.
