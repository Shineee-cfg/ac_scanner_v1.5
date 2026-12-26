#include "platform/process.hpp"

#include <tlhelp32.h>
#include <cstdio>
#include <cstdint>
#include <string>

#include "platform/format.hpp"

bool InModule(const Target& t, Addr a) { return a >= t.modBase && a < t.modBase + t.modSize; }

// ============================================================================
//  Fase 1: proceso, módulo y handle
// ============================================================================

bool FindProcessId(const std::wstring& name, DWORD& pidOut, int& matches) {
  ScopedHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
  if (!snap.valid()) {
    std::fprintf(stderr, "[!] CreateToolhelp32Snapshot(PROCESS) falló: %lu\n", GetLastError());
    return false;
  }
  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof pe;
  matches = 0;
  if (Process32FirstW(snap.get(), &pe)) {
    do {
      if (_wcsicmp(pe.szExeFile, name.c_str()) == 0) {
        if (matches == 0) pidOut = pe.th32ProcessID;
        ++matches;
      }
    } while (Process32NextW(snap.get(), &pe));
  }
  return matches > 0;  // el snapshot se cierra solo (RAII)
}

bool FindMainModule(DWORD pid, const std::wstring& name, Target& t) {
  // SNAPMODULE32 junto a SNAPMODULE permite listar módulos de 32 bits (WOW64)
  // desde un host de 64 bits. ERROR_BAD_LENGTH es transitorio: se reintenta.
  ScopedHandle snap;
  for (int attempt = 0; attempt < 10; ++attempt) {
    snap.reset(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (snap.valid()) break;
    if (GetLastError() != ERROR_BAD_LENGTH) break;
    Sleep(50);
  }
  if (!snap.valid()) {
    std::fprintf(stderr, "[!] CreateToolhelp32Snapshot(MODULE) falló: %lu\n", GetLastError());
    return false;
  }
  MODULEENTRY32W me{};
  me.dwSize = sizeof me;
  bool first = true, found = false;
  if (Module32FirstW(snap.get(), &me)) {
    do {
      // El primer módulo enumerado es el ejecutable principal; se prefiere la coincidencia por nombre.
      if (first || _wcsicmp(me.szModule, name.c_str()) == 0) {
        t.modName = ToUtf8(me.szModule);
        t.modBase = reinterpret_cast<std::uintptr_t>(me.modBaseAddr);
        t.modSize = me.modBaseSize;
        found = true;
      }
      if (_wcsicmp(me.szModule, name.c_str()) == 0) break;
      first = false;
    } while (Module32NextW(snap.get(), &me));
  }
  return found;
}
