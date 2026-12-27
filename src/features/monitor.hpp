#pragma once

// Monitor de memoria por polling (SOLO LECTURA): --monitor, --monitor-addr y --monitor-ammo.

#include "core/target.hpp"

#include <cstddef>

struct Config;  // definido en features/config.hpp (lo usa RunMonitor)

enum class MonitorType { I32, F32, U8, Ptr };

struct MonitorCfg {
  bool enabled = false;
  bool isAmmo = false;           // true: modo --monitor-ammo (usa Config::offAmmo)
  Addr addr = 0;                 // modo genérico: dirección absoluta, o RVA si isRva
  bool isRva = false;            // --monitor: la base del módulo solo se conoce al ejecutar
  std::size_t intervalMs = 16;
  MonitorType type = MonitorType::I32;  // solo modo genérico
  std::size_t maxChanges = 20;   // 0 = sin tope (es el valor por defecto en modo ammo)
  int timeoutMs = 60000;         // 0 = sin límite
};

// Devuelve 0 si para por maxChanges, timeout o Ctrl+C; 1 si falla una lectura.
int RunMonitor(const Target& t, const Config& c);
