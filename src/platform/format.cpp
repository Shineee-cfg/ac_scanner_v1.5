#include "platform/format.hpp"

#include <cstdio>

std::string Hex(Addr v, std::size_t ptrSize) {
  char b[40];
  std::snprintf(b, sizeof b, "0x%0*llX", static_cast<int>(ptrSize * 2), static_cast<unsigned long long>(v));
  return b;
}

std::string H(const Target& t, Addr v) { return Hex(v, t.ptrSize); }

std::string Off(std::int64_t v) {
  char b[40];
  if (v < 0) std::snprintf(b, sizeof b, "-0x%llX", static_cast<unsigned long long>(-v));
  else       std::snprintf(b, sizeof b, "+0x%llX", static_cast<unsigned long long>(v));
  return b;
}

// "ac_client.exe+0x17E0A8" si cae dentro del módulo principal.
std::string Rel(const Target& t, Addr a) {
  if (!InModule(t, a)) return "";
  char b[96];
  std::snprintf(b, sizeof b, "%s+0x%llX", t.modName.c_str(), static_cast<unsigned long long>(a - t.modBase));
  return b;
}

std::wstring ToWide(const std::string& s) {
  if (s.empty()) return L"";
  int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
  std::wstring w(static_cast<std::size_t>(n), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &w[0], n);
  w.resize(static_cast<std::size_t>(n) - 1);
  return w;
}

std::string ToUtf8(const wchar_t* w) {
  int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
  if (n <= 1) return "";
  std::string s(static_cast<std::size_t>(n), '\0');
  WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, nullptr, nullptr);
  s.resize(static_cast<std::size_t>(n) - 1);
  return s;
}

void Section(const char* title) { std::printf("\n=== %s ===\n", title); }
