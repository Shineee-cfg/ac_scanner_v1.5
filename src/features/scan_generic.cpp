#include "features/scan_generic.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "core/scan.hpp"
#include "platform/format.hpp"

int RunScan(const Target& t, const Config& c) {
  const bool ptrScan = (c.scan == Config::Scan::Ref || c.scan == Config::Scan::Range);
  const int scope = c.scope >= 0 ? c.scope : (ptrScan ? 0 : 1);
  const Addr lo = scope == 0 ? t.modBase : t.minAddr;
  const Addr hi = scope == 0 ? t.modBase + t.modSize : t.maxAddr + 1;

  Section("escáner");
  std::printf("Ámbito: %s [%s, %s)\n", scope == 0 ? "módulo principal" : "todo el espacio de usuario",
              H(t, lo).c_str(), H(t, hi).c_str());

  Addr scanned = 0;
  std::size_t hits = 0;
  auto printHit = [&](Addr a, const char* what) {
    std::string rel = Rel(t, a);
    std::printf("  %s  %s%s%s\n", H(t, a).c_str(), what, rel.empty() ? "" : "   <- ", rel.c_str());
  };

  if (c.scan == Config::Scan::I32) {
    const std::int32_t target = static_cast<std::int32_t>(c.scanI32);
    std::printf("Buscando i32 == %d\n", target);
    hits = ScanAligned(t, lo, hi, 4, c.maxResults,
        [&](const std::uint8_t* p) { std::int32_t v; std::memcpy(&v, p, 4); return v == target; },
        [&](Addr a, const std::uint8_t*) { printHit(a, ""); }, &scanned);
  } else if (c.scan == Config::Scan::F32) {
    const float target = static_cast<float>(c.scanF32);
    std::printf("Buscando f32 ~= %f (±0.001)\n", static_cast<double>(target));
    hits = ScanAligned(t, lo, hi, 4, c.maxResults,
        [&](const std::uint8_t* p) { float v; std::memcpy(&v, p, 4); return std::fabs(v - target) < 0.001f; },
        [&](Addr a, const std::uint8_t* p) { float v; std::memcpy(&v, p, 4); char b[32]; std::snprintf(b, sizeof b, "= %f", static_cast<double>(v)); printHit(a, b); },
        &scanned);
  } else {
    const std::size_t ps = t.ptrSize;
    std::printf("Buscando punteros (%llu bytes) con valor en [%s, %s]\n", static_cast<unsigned long long>(ps),
                H(t, c.scanLo).c_str(), H(t, c.scanHi).c_str());
    hits = ScanAligned(t, lo, hi, ps, c.maxResults,
        [&](const std::uint8_t* p) {
          Addr v = 0;
          if (ps == 4) { std::uint32_t x; std::memcpy(&x, p, 4); v = x; } else { std::uint64_t x; std::memcpy(&x, p, 8); v = x; }
          return v >= c.scanLo && v <= c.scanHi;
        },
        [&](Addr a, const std::uint8_t* p) {
          Addr v = 0;
          if (ps == 4) { std::uint32_t x; std::memcpy(&x, p, 4); v = x; } else { std::uint64_t x; std::memcpy(&x, p, 8); v = x; }
          printHit(a, ("-> " + H(t, v)).c_str());
        }, &scanned);
  }
  std::printf("Resultados: %llu%s | bytes escaneados: %llu\n", static_cast<unsigned long long>(hits),
              hits >= c.maxResults ? " (tope --max-results alcanzado)" : "", static_cast<unsigned long long>(scanned));
  return 0;
}
