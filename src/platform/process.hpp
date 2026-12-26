#pragma once

// Base de la capa de plataforma: <windows.h>, el tipo Addr, el RAII de handles y el
// contexto del objetivo. ScopedHandle, Target e InModule viven aquí (y no en core/)
// porque platform/ los necesita y no puede incluir cabeceras de core/.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>

using Addr = std::uint64_t;  // Dirección virtual del PROCESO OBJETIVO (no del host)

// ============================================================================
//  RAII para handles (snapshots y procesos)
// ============================================================================
class ScopedHandle {
 public:
  ScopedHandle() = default;
  explicit ScopedHandle(HANDLE h) : h_(h) {}
  ~ScopedHandle() { reset(); }
  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;
  ScopedHandle(ScopedHandle&& o) noexcept : h_(o.h_) { o.h_ = nullptr; }
  ScopedHandle& operator=(ScopedHandle&& o) noexcept {
    if (this != &o) { reset(); h_ = o.h_; o.h_ = nullptr; }
    return *this;
  }
  // CreateToolhelp32Snapshot falla con INVALID_HANDLE_VALUE; OpenProcess con NULL.
  bool valid() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }
  HANDLE get() const { return h_; }
  void reset(HANDLE h = nullptr) {
    if (valid()) CloseHandle(h_);
    h_ = h;
  }
 private:
  HANDLE h_ = nullptr;
};

// ============================================================================
//  Contexto del proceso objetivo
// ============================================================================
struct Target {
  DWORD pid = 0;
  HANDLE h = nullptr;          // prestado: lo posee un ScopedHandle en main()
  std::string modName;         // nombre del módulo principal
  Addr modBase = 0;            // dirección base (ASLR ya resuelto)
  Addr modSize = 0;
  std::size_t ptrSize = 4;     // 4 si el objetivo es de 32 bits, 8 si es de 64
  Addr minAddr = 0x10000;      // rango de usuario válido
  Addr maxAddr = 0x7FFEFFFF;
};

bool InModule(const Target& t, Addr a);

// Fase 1: localizar el proceso y su módulo principal.
bool FindProcessId(const std::wstring& name, DWORD& pidOut, int& matches);
bool FindMainModule(DWORD pid, const std::wstring& name, Target& t);
