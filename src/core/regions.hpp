#pragma once

#include "core/target.hpp"

#include <cstddef>
#include <functional>

// ============================================================================
//  Regiones de memoria y escáner genérico
// ============================================================================

using RegionCb = std::function<bool(const MEMORY_BASIC_INFORMATION&)>;  // false = detener

void ForEachReadableRegion(const Target& t, Addr lo, Addr hi, const RegionCb& cb);

inline constexpr std::size_t kChunk = 1u << 20;  // 1 MiB (múltiplo de cualquier slot usado)

void ListRegions(const Target& t);
