#include "core/scan.hpp"

#include <cstdint>

#include "core/regions.hpp"

// Recorre [scopeLo, scopeHi) y evalúa cada "slot" alineado a su tamaño.
std::size_t ScanAligned(const Target& t, Addr scopeLo, Addr scopeHi, std::size_t slot,
                        std::size_t maxResults, const MatchFn& match, const HitFn& onHit,
                        Addr* bytesScanned) {
  std::size_t hits = 0;
  Addr scanned = 0;
  ForEachChunk(t, scopeLo, scopeHi, slot - 1, false, scanned,
               [&](std::uint64_t base, const std::uint8_t* buf, std::size_t got, std::size_t posLimit) {
                 for (std::size_t i = static_cast<std::size_t>((slot - base % slot) % slot);
                      i < posLimit && i + slot <= got; i += slot) {
                   if (!match(buf + i)) continue;
                   onHit(base + i, buf + i);
                   if (++hits >= maxResults) return false;
                 }
                 return true;
               });
  if (bytesScanned) *bytesScanned = scanned;
  return hits;
}
