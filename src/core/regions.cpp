#include "core/regions.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>

#include "core/memory.hpp"
#include "platform/format.hpp"

void ForEachReadableRegion(const Target& t, Addr lo, Addr hi, const RegionCb& cb) {
  Addr addr = std::max(lo, t.minAddr);
  hi = std::min(hi, t.maxAddr + 1);
  while (addr < hi) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(t.h, P(addr), &mbi, sizeof mbi) != sizeof mbi) break;
    const Addr base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
    const Addr next = base + mbi.RegionSize;
    if (mbi.State == MEM_COMMIT && IsReadableProtect(mbi.Protect)) {
      if (!cb(mbi)) return;
    }
    if (next <= addr) break;  // protección ante desbordamiento
    addr = next;
  }
}

void ListRegions(const Target& t) {
  std::printf("%-*s %-12s %-5s %-8s %s\n", static_cast<int>(t.ptrSize * 2 + 2), "BASE", "TAMAÑO", "PROT", "TIPO", "MÓDULO");
  std::size_t n = 0;
  ForEachReadableRegion(t, t.minAddr, t.maxAddr + 1, [&](const MEMORY_BASIC_INFORMATION& mbi) {
    const Addr base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
    std::printf("%s 0x%08llX   %-5s %-8s %s\n", H(t, base).c_str(),
                static_cast<unsigned long long>(mbi.RegionSize), ProtStr(mbi.Protect),
                TypeStr(mbi.Type), InModule(t, base) ? t.modName.c_str() : "");
    ++n;
    return true;
  });
  std::printf("Total: %llu regiones legibles.\n", static_cast<unsigned long long>(n));
}
