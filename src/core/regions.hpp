#pragma once

#include "core/target.hpp"
#include "core/walk.hpp"

#include <cstddef>
#include <functional>

// ============================================================================
//  Regiones de memoria
// ============================================================================

using RegionCb = std::function<bool(const MEMORY_BASIC_INFORMATION&)>;  // false = detener

void ForEachReadableRegion(const Target& t, Addr lo, Addr hi, const RegionCb& cb);

// Recorre por bloques las zonas legibles de [lo, hi). Las regiones contiguas se unen, así que no
// se pierden coincidencias que crucen el borde entre dos. execOnly limita a páginas ejecutables.
// Es el único bucle de lectura masiva: lo usan el escáner, la view matrix y las referencias.
void ForEachChunk(const Target& t, Addr lo, Addr hi, std::size_t overlap, bool execOnly, Addr& scanned,
                  const ChunkFn& cb);

void ListRegions(const Target& t);
