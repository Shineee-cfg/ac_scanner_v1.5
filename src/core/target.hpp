#pragma once

// Contexto del proceso objetivo. ScopedHandle, Target, InModule y Addr se declaran en
// platform/process.hpp y se re-exportan aquí.

#include "platform/process.hpp"

inline LPCVOID P(Addr a) {
  return reinterpret_cast<LPCVOID>(static_cast<std::uintptr_t>(a));
}

bool Plausible(const Target& t, Addr a);

// Determina bitness del objetivo y rango de direcciones válido.
bool InitTargetInfo(Target& t);
