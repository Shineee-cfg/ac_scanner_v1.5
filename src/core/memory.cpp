#include "core/memory.hpp"

#include <cstdint>
#include <cstdio>

#include "platform/format.hpp"

bool IsReadableProtect(DWORD p) {
  if (p & (PAGE_GUARD | PAGE_NOACCESS)) return false;
  const DWORD readable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                         PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
  return (p & readable) != 0;
}

bool IsExecProtect(DWORD p) {
  if (p & (PAGE_GUARD | PAGE_NOACCESS)) return false;
  return (p & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

const char* ProtStr(DWORD p) {
  if (p & PAGE_GUARD) return "GUARD";
  switch (p & 0xFF) {
    case PAGE_NOACCESS:          return "---";
    case PAGE_READONLY:          return "R--";
    case PAGE_READWRITE:         return "RW-";
    case PAGE_WRITECOPY:         return "RWC";
    case PAGE_EXECUTE:           return "--X";
    case PAGE_EXECUTE_READ:      return "R-X";
    case PAGE_EXECUTE_READWRITE: return "RWX";
    case PAGE_EXECUTE_WRITECOPY: return "RWXC";
    default:                     return "???";
  }
}

const char* TypeStr(DWORD ty) {
  switch (ty) {
    case MEM_IMAGE:   return "IMAGE";
    case MEM_MAPPED:  return "MAPPED";
    case MEM_PRIVATE: return "PRIVATE";
    default:          return "?";
  }
}

// Lee exactamente n bytes. Nunca lanza; devuelve un diagnóstico.
ReadResult ReadBytes(const Target& t, Addr addr, void* out, std::size_t n) {
  ReadResult r;
  if (addr == 0) { r.status = ReadStatus::NullAddress; return r; }
  const Addr last = addr + n - 1;
  if (!Plausible(t, addr) || last < addr || last > t.maxAddr) { r.status = ReadStatus::OutOfRange; return r; }
  SIZE_T got = 0;
  if (!ReadProcessMemory(t.h, P(addr), out, n, &got)) {
    r.err = GetLastError();
    r.got = got;
    r.status = ReadStatus::Failed;
    return r;
  }
  r.got = got;
  r.status = (got == n) ? ReadStatus::Ok : ReadStatus::Partial;
  return r;
}

// Lee un puntero respetando el tamaño de puntero del OBJETIVO (4 u 8 bytes).
ReadResult ReadPtr(const Target& t, Addr addr, Addr& out) {
  out = 0;
  if (t.ptrSize == 4) {
    std::uint32_t v = 0;
    ReadResult r = ReadValue(t, addr, v);
    if (r.ok()) out = v;
    return r;
  }
  std::uint64_t v = 0;
  ReadResult r = ReadValue(t, addr, v);
  if (r.ok()) out = v;
  return r;
}

std::string DescribeRegionAt(const Target& t, Addr addr) {
  MEMORY_BASIC_INFORMATION mbi{};
  if (VirtualQueryEx(t.h, P(addr), &mbi, sizeof mbi) != sizeof mbi) return "VirtualQueryEx falló";
  const char* st = mbi.State == MEM_COMMIT ? "COMMIT" : (mbi.State == MEM_RESERVE ? "RESERVE" : "FREE");
  char b[256];
  std::snprintf(b, sizeof b, "región %s +0x%llX, estado=%s, prot=%s, tipo=%s",
                H(t, reinterpret_cast<std::uintptr_t>(mbi.BaseAddress)).c_str(),
                static_cast<unsigned long long>(mbi.RegionSize), st,
                mbi.State == MEM_COMMIT ? ProtStr(mbi.Protect) : "-",
                mbi.State == MEM_FREE ? "-" : TypeStr(mbi.Type));
  return b;
}

std::string WhyFailed(const Target& t, Addr addr, const ReadResult& r) {
  char b[400];
  switch (r.status) {
    case ReadStatus::Ok:         return "OK";
    case ReadStatus::NullAddress: return "puntero nulo (0x0)";
    case ReadStatus::OutOfRange:
      std::snprintf(b, sizeof b, "dirección %s fuera del rango de usuario [%s, %s]",
                    H(t, addr).c_str(), H(t, t.minAddr).c_str(), H(t, t.maxAddr).c_str());
      return b;
    case ReadStatus::Partial:
      std::snprintf(b, sizeof b, "lectura parcial (%llu bytes); %s",
                    static_cast<unsigned long long>(r.got), DescribeRegionAt(t, addr).c_str());
      return b;
    case ReadStatus::Failed: {
      const char* hint = r.err == ERROR_PARTIAL_COPY  ? " (ERROR_PARTIAL_COPY: página no mapeada o no legible)"
                       : r.err == ERROR_ACCESS_DENIED ? " (acceso denegado)"
                       : r.err == ERROR_INVALID_HANDLE ? " (handle inválido: ¿el proceso terminó?)"
                       : "";
      std::snprintf(b, sizeof b, "ReadProcessMemory falló, GetLastError=%lu%s; %s",
                    static_cast<unsigned long>(r.err), hint, DescribeRegionAt(t, addr).c_str());
      return b;
    }
  }
  return "?";
}
