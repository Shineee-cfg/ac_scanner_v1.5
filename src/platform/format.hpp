#pragma once

#include "platform/process.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

// ============================================================================
//  Utilidades de formato
// ============================================================================

std::string Hex(Addr v, std::size_t ptrSize);
std::string H(const Target& t, Addr v);
std::string Off(std::int64_t v);
// "ac_client.exe+0x17E0A8" si cae dentro del módulo principal.
std::string Rel(const Target& t, Addr a);
std::wstring ToWide(const std::string& s);
std::string ToUtf8(const wchar_t* w);
// Encabezado "=== título ===" de cada modo.
void Section(const char* title);
