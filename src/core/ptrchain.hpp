#pragma once

#include "core/target.hpp"

#include <cstdint>
#include <vector>

// ============================================================================
//  Cadena de punteros multinivel (dereferencing paso a paso)
// ============================================================================
// Semántica (idéntica a Cheat Engine):
//   cur = start
//   para cada offset: p = *(cur) ; cur = p + offset
// Devuelve `cur` FINAL sin desreferenciar (es la dirección del dato buscado).

bool DerefChain(const Target& t, Addr start, const std::vector<std::int64_t>& offs,
                Addr& finalAddr, bool verbose = true);
