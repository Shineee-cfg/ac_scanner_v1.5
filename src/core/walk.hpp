#pragma once

// Recorrido por bloques de un rango de memoria. Sin Win32: se prueba con un lector simulado.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>

inline constexpr std::size_t kChunk = 1u << 20;     // 1 MiB por bloque
inline constexpr std::size_t kPageSize = 0x1000;    // granularidad con la que se salta lo ilegible

// Lee hasta n bytes desde addr y devuelve cuántos leyó (0 si no pudo).
using ReadFn = std::function<std::size_t(std::uint64_t addr, void* out, std::size_t n)>;

// Evalúa SOLO las posiciones i < posLimit de buf (con `got` bytes válidos). Las restantes se
// reevalúan en el bloque siguiente gracias al solape: no hay huecos ni duplicados.
// Devuelve false para detener el recorrido.
using ChunkFn = std::function<bool(std::uint64_t base, const std::uint8_t* buf, std::size_t got, std::size_t posLimit)>;

// Recorre [cur, end). Si un bloque no se puede leer entero, se completa página a página, así que
// solo se pierden las páginas realmente ilegibles. Devuelve false si cb detuvo el recorrido.
bool WalkChunks(std::uint64_t cur, std::uint64_t end, std::size_t chunk, std::size_t overlap, std::size_t page,
                std::vector<std::uint8_t>& buf, const ReadFn& rd, std::uint64_t& scanned, const ChunkFn& cb);
