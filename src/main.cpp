/*
 * Capas: main -> cli, features, core, platform | cli -> features, core, platform
 *        features -> core, platform | core -> platform | platform -> Win32 + stdlib
 *
 *   platform/process        ScopedHandle, Target, InModule, FindProcessId, FindMainModule
 *   platform/format         Hex, H, Off, Rel, ToWide, ToUtf8, Section
 *   core/target             P, Plausible, InitTargetInfo
 *   core/memory             ReadStatus, ReadResult, lectura y diagnóstico
 *   core/walk               WalkChunks (recorrido por bloques, sin Win32)
 *   core/regions            ForEachReadableRegion, ForEachChunk, ListRegions
 *   core/scan               ScanAligned
 *   core/ptrchain           DerefChain
 *   features/viewmatrix     evaluación, validación y búsqueda de matrices
 *   features/refs           referencias (--rd*) y RunRefQuery
 *   features/config         Config
 *   features/inspect        DumpPlayer, InspectDefault, RunChain
 *   features/scan_generic   RunScan
 *   features/monitor        MonitorCfg, RunMonitor (--monitor*)
 *   cli/args                ParseNumber, ParseOffsetList, PrintUsage, ParseArgs
 *   main.cpp                RunViewMatrixValidate, main
 *
 * ScopedHandle, Target e InModule están una capa más abajo de lo previsto
 * para que ninguna capa incluya cabeceras de una superior.
 */

/*
 * ac_mem_scanner - Inspector de memoria externa (SOLO LECTURA) para ac_client.exe
 *
 * Objetivo: diagnosticar y validar, en un entorno de prueba local de AssaultCube
 * (motor open-source), los punteros a `localplayer` y `entitylist` y localizar /
 * validar la matriz de vista (`view matrix`, 4x4 floats). Historial: CHANGELOG.md.
 *
 * Módulo de referencias (`--rd*`): búsqueda/inspección, también SOLO LECTURA, de
 * referencias asociadas a `raydamage`: cadena (ASCII/UTF-16), patrón de bytes con
 * comodines, o dirección/RVA candidata + xrefs (punteros absolutos, call/jmp/jcc
 * rel32 y, en x64, disp32 RIP-relativo). Ver MÓDULO REFERENCIAS más abajo.
 *
 * Garantías de diseño:
 *   - Solo lectura: no usa WriteProcessMemory, VirtualProtectEx, hooks,
 *     shellcode ni inyección de DLLs. No dibuja ni interactúa con el juego.
 *   - Handle con privilegios mínimos: PROCESS_VM_READ | PROCESS_QUERY_INFORMATION.
 *   - Todo handle (snapshot / proceso) se cierra por RAII.
 */
// Compilación (desde la raíz del proyecto):
//   CMake    : cmake -S . -B build && cmake --build build --config Release
//   MinGW-w64: g++ -std=c++17 -O2 -Wall -Wextra -static -Isrc src/main.cpp src/cli/args.cpp src/core/*.cpp src/platform/*.cpp src/features/*.cpp -o ac_mem_scanner.exe
//   MSVC     : cl /EHsc /O2 /std:c++17 /W4 /utf-8 /Isrc src/main.cpp src/cli/args.cpp src/core/*.cpp src/platform/*.cpp src/features/*.cpp /Fe:ac_mem_scanner.exe
//
// Funciona compilado en x86 o x64 (detecta el tamaño de puntero del objetivo).

#include <algorithm>
#include <cstdio>
#include <cstdint>
#include <string>

#include "cli/args.hpp"
#include "core/regions.hpp"
#include "core/target.hpp"
#include "features/inspect.hpp"
#include "features/monitor.hpp"
#include "features/refs.hpp"
#include "features/scan_generic.hpp"
#include "features/viewmatrix.hpp"
#include "platform/format.hpp"
#include "platform/process.hpp"
#include "version.hpp"

// Valida todas las matrices indicadas con --vm / --vm-addr.
static int RunViewMatrixValidate(const Target& t, const Config& c) {
  Section("view matrix (validación)");
  int bad = 0;
  for (std::int64_t rva : c.vmRvas) {
    char label[64];
    std::snprintf(label, sizeof label, "--vm %s", Off(rva).c_str());
    if (!ValidateMatrixAt(t, t.modBase + static_cast<Addr>(rva), label, c.precision, c.vmTol)) ++bad;
  }
  for (Addr a : c.vmAddrs) {
    if (!ValidateMatrixAt(t, a, "--vm-addr", c.precision, c.vmTol)) ++bad;
  }
  return bad ? 1 : 0;
}

// ============================================================================
//  main
// ============================================================================

int main(int argc, char** argv) {
  SetConsoleOutputCP(CP_UTF8);

  Config cfg;
  switch (ParseArgs(argc, argv, cfg)) {
    case ParseOutcome::Help:  PrintUsage(argv[0]); return 0;
    // Sin volcar toda la ayuda: taparía el mensaje de error.
    case ParseOutcome::Error: std::fprintf(stderr, "Usa --help para ver las opciones.\n"); return 2;
    case ParseOutcome::Version: std::printf("ac_mem_scanner %s\n", kVersion); return 0;
    case ParseOutcome::Run:   break;
  }

  std::printf("ac_mem_scanner %s - modo SOLO LECTURA (sin WriteProcessMemory / hooks / inyección)\n", kVersion);

  // 1) PID por nombre ------------------------------------------------------
  const std::wstring wname = ToWide(cfg.procName);
  Target t;
  int matches = 0;
  if (!FindProcessId(wname, t.pid, matches)) {
    std::fprintf(stderr, "[!] No se encontró el proceso '%s'. ¿Está en ejecución?\n", cfg.procName.c_str());
    return 1;
  }
  std::printf("[+] Proceso '%s' PID=%lu%s\n", cfg.procName.c_str(), static_cast<unsigned long>(t.pid),
              matches > 1 ? "  (hay varias instancias; se usa la primera)" : "");

  // 2) Módulo principal ----------------------------------------------------
  if (!FindMainModule(t.pid, wname, t)) {
    std::fprintf(stderr, "[!] No se pudo obtener el módulo principal (¿bitness/permisos?).\n");
    return 1;
  }

  // 3) Handle con privilegios mínimos de lectura ---------------------------
  ScopedHandle proc(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, t.pid));
  if (!proc.valid()) {
    std::fprintf(stderr, "[!] OpenProcess falló: %lu%s\n", GetLastError(),
                 GetLastError() == ERROR_ACCESS_DENIED ? " (acceso denegado: prueba con otro nivel de integridad/usuario)" : "");
    return 1;
  }
  t.h = proc.get();
  if (!InitTargetInfo(t)) return 1;

  std::printf("[+] Módulo %s base=%s tamaño=0x%llX | objetivo de %d bits | rango usuario [%s, %s]\n",
              t.modName.c_str(), H(t, t.modBase).c_str(), static_cast<unsigned long long>(t.modSize),
              static_cast<int>(t.ptrSize * 8), H(t, t.minAddr).c_str(), H(t, t.maxAddr).c_str());

  // 4) Modos ---------------------------------------------------------------
  // Los modos "autónomos" (regions / chain / scan / vm-scan / rd / monitor) sustituyen al volcado
  // por defecto de localplayer+entitylist, salvo que se pida --inspect.
  // --vm / --vm-addr se AÑADEN al volcado por defecto (integración), salvo --skip-inspect.
  int rc = 0;
  const bool standalone = cfg.listRegions || cfg.haveChain || cfg.scan != Config::Scan::None || cfg.vmScan ||
                          cfg.rd.enabled || cfg.monitor.enabled;
  const bool runInspect = !cfg.skipInspect && (cfg.forceInspect || !standalone);
  const bool runVmValidate = !cfg.vmRvas.empty() || !cfg.vmAddrs.empty();

  if (cfg.listRegions) ListRegions(t);
  if (runInspect)      rc = std::max(rc, InspectDefault(t, cfg));
  if (runVmValidate)   rc = std::max(rc, RunViewMatrixValidate(t, cfg));
  if (cfg.vmScan) {
    Section("búsqueda de view matrix");
    rc = std::max(rc, RunViewMatrixScan(t, cfg.scope >= 0 ? cfg.scope : 0, cfg.maxResults, cfg.vmTol,
                                        cfg.vmDiffMs, cfg.precision));
  }
  if (cfg.rd.enabled)  rc = std::max(rc, RunRefQuery(t, cfg));
  if (cfg.monitor.enabled) rc = std::max(rc, RunMonitor(t, cfg));
  if (cfg.haveChain)   rc = std::max(rc, RunChain(t, cfg));
  if (cfg.scan != Config::Scan::None) rc = std::max(rc, RunScan(t, cfg));

  // `proc` se cierra al salir del ámbito (RAII); los snapshots ya se cerraron.
  std::printf("\n[%s] Fin (código %d).\n", rc == 0 ? "OK" : "!", rc);
  return rc;
}
