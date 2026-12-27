#include "core/regions.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <vector>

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

void ForEachChunk(const Target& t, Addr lo, Addr hi, std::size_t overlap, bool execOnly, Addr& scanned,
                  const ChunkFn& cb) {
  std::vector<std::uint8_t> buf(kChunk);
  const ReadFn rd = [&](std::uint64_t a, void* out, std::size_t n) -> std::size_t {
    SIZE_T got = 0;
    ReadProcessMemory(t.h, P(a), out, n, &got);  // parcial tolerado: se usan los `got` bytes válidos
    return static_cast<std::size_t>(got);
  };
  Addr from = 0, to = 0;  // tramo contiguo pendiente de recorrer
  bool go = true;
  const auto flush = [&]() {
    if (to > from) go = WalkChunks(from, to, kChunk, overlap, kPageSize, buf, rd, scanned, cb);
  };
  ForEachReadableRegion(t, lo, hi, [&](const MEMORY_BASIC_INFORMATION& mbi) {
    if (execOnly && !IsExecProtect(mbi.Protect)) return true;
    const Addr rb = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
    const Addr a = std::max(rb, lo);
    const Addr b = std::min<Addr>(rb + mbi.RegionSize, hi);
    if (a >= b) return true;
    if (a == to) { to = b; return true; }  // contigua: se une
    flush();
    from = a;
    to = b;
    return go;
  });
  if (go) flush();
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
