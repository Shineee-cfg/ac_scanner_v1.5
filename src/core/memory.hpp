#pragma once

#include "core/target.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

// ============================================================================
//  Lectura segura de memoria
// ============================================================================

enum class ReadStatus { Ok, NullAddress, OutOfRange, Failed, Partial };

struct ReadResult {
  ReadStatus status = ReadStatus::Ok;
  DWORD err = 0;
  SIZE_T got = 0;
  bool ok() const { return status == ReadStatus::Ok; }
};

bool IsReadableProtect(DWORD p);
bool IsExecProtect(DWORD p);
const char* ProtStr(DWORD p);
const char* TypeStr(DWORD ty);

// Lee exactamente n bytes. Nunca lanza; devuelve un diagnóstico.
ReadResult ReadBytes(const Target& t, Addr addr, void* out, std::size_t n);

template <class T>
ReadResult ReadValue(const Target& t, Addr addr, T& out) {
  return ReadBytes(t, addr, &out, sizeof(T));
}

// Lee un puntero respetando el tamaño de puntero del OBJETIVO (4 u 8 bytes).
ReadResult ReadPtr(const Target& t, Addr addr, Addr& out);

std::string DescribeRegionAt(const Target& t, Addr addr);
std::string WhyFailed(const Target& t, Addr addr, const ReadResult& r);
