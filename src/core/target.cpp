#include "core/target.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>

bool Plausible(const Target& t, Addr a) { return a >= t.minAddr && a <= t.maxAddr; }

// Determina bitness del objetivo y rango de direcciones válido.
bool InitTargetInfo(Target& t) {
  SYSTEM_INFO si{};
  GetNativeSystemInfo(&si);
  t.minAddr = reinterpret_cast<std::uintptr_t>(si.lpMinimumApplicationAddress);
  t.maxAddr = reinterpret_cast<std::uintptr_t>(si.lpMaximumApplicationAddress);

  BOOL targetWow = FALSE;
  if (!IsWow64Process(t.h, &targetWow)) return false;

  if (sizeof(void*) == 8) {
    t.ptrSize = targetWow ? 4 : 8;
  } else {
    BOOL hostWow = FALSE;
    IsWow64Process(GetCurrentProcess(), &hostWow);
    if (hostWow && !targetWow) {
      std::fprintf(stderr, "[!] Host de 32 bits y objetivo de 64 bits: compila esta herramienta en x64.\n");
      return false;
    }
    t.ptrSize = 4;
  }
  if (t.ptrSize == 4) t.maxAddr = std::min<Addr>(t.maxAddr, 0xFFFFFFFFull);
  return true;
}
