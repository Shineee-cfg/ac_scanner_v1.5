#include "core/scan.hpp"

#include <algorithm>
#include <cstdint>
#include <vector>

#include "core/regions.hpp"

// Recorre [scopeLo, scopeHi) leyendo por bloques y evalúa cada "slot" alineado.
std::size_t ScanAligned(const Target& t, Addr scopeLo, Addr scopeHi, std::size_t slot,
                               std::size_t maxResults, const MatchFn& match, const HitFn& onHit,
                               Addr* bytesScanned) {
  std::vector<std::uint8_t> buf(kChunk);
  std::size_t hits = 0;
  Addr scanned = 0;
  ForEachReadableRegion(t, scopeLo, scopeHi, [&](const MEMORY_BASIC_INFORMATION& mbi) {
    const Addr rb = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
    const Addr re = rb + mbi.RegionSize;
    Addr cur = (std::max(rb, scopeLo) + (slot - 1)) & ~static_cast<Addr>(slot - 1);
    const Addr end = std::min(re, scopeHi);
    while (cur < end) {
      std::size_t want = static_cast<std::size_t>(std::min<Addr>(kChunk, end - cur));
      want &= ~(slot - 1);
      if (want == 0) break;
      SIZE_T got = 0;
      // Se ignora el booleano: ante lectura parcial se usan los `got` bytes válidos.
      ReadProcessMemory(t.h, P(cur), buf.data(), want, &got);
      got &= ~static_cast<SIZE_T>(slot - 1);
      scanned += got;
      for (std::size_t i = 0; i + slot <= got; i += slot) {
        if (match(&buf[i])) {
          onHit(cur + i, &buf[i]);
          if (++hits >= maxResults) return false;
        }
      }
      cur += want;  // se avanza `want` (no `got`) para conservar la alineación
    }
    return true;
  });
  if (bytesScanned) *bytesScanned = scanned;
  return hits;
}
