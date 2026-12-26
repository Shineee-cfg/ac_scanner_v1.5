#pragma once

#include "core/target.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>

using MatchFn = std::function<bool(const std::uint8_t*)>;
using HitFn = std::function<void(Addr, const std::uint8_t*)>;

// Recorre [scopeLo, scopeHi) leyendo por bloques y evalúa cada "slot" alineado.
std::size_t ScanAligned(const Target& t, Addr scopeLo, Addr scopeHi, std::size_t slot,
                        std::size_t maxResults, const MatchFn& match, const HitFn& onHit,
                        Addr* bytesScanned = nullptr);
