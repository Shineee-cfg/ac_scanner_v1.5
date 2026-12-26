#pragma once

// Volcado de localplayer/entitylist y cadenas de punteros.
// Config (solo datos) se define aquí para que features/ no dependa de cli/;
// quien lo rellena desde argv sigue siendo cli/args.cpp.

#include "core/target.hpp"
#include "features/refs.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct Config {
  std::string procName = "ac_client.exe";

  // RVAs (relativas a la base del módulo) y offsets de campos.
  // VALORES ORIENTATIVOS para AssaultCube 1.3.0.2 (32 bits). Cambian entre
  // versiones/builds: verifícalos con tu binario y ajústalos por CLI.
  std::int64_t localPlayerRva = 0x17E0A8;  // puntero a playerent* (localplayer)
  std::int64_t entListRva     = 0x18AC04;  // vector<playerent*>.buf
  std::int64_t entCountRva    = 0x18AC0C;  // vector<playerent*>.ulen (int32)
  std::int64_t offHealth = 0xEC;
  std::int64_t offArmor  = 0xF0;
  std::int64_t offPos    = 0x28;   // 3 floats consecutivos (x, y, z)
  std::int64_t offName   = 0x205;  // char[16]
  std::int64_t offYaw    = 0x34;   // AC 1.3.0.2: grados, [0, 360)
  std::int64_t offPitch  = 0x38;   // AC 1.3.0.2: grados, [-90, 90]
  int maxEnts = 32;

  bool listRegions = false;
  bool noEntities = false;
  bool forceInspect = false;  // --inspect: ejecuta localplayer/entitylist aunque haya otro modo
  bool skipInspect = false;   // --skip-inspect: no ejecuta localplayer/entitylist

  bool haveChain = false;
  std::int64_t chainRva = 0;
  std::vector<std::int64_t> chainOffs;
  std::string chainType = "i32";

  enum class Scan { None, I32, F32, Ref, Range } scan = Scan::None;
  std::int64_t scanI32 = 0;
  double scanF32 = 0;
  Addr scanLo = 0, scanHi = 0;
  int scope = -1;  // -1 auto, 0 módulo, 1 todo el espacio
  std::size_t maxResults = 100;

  // View matrix
  std::vector<std::int64_t> vmRvas;   // --vm <rva>        (relativa al módulo)
  std::vector<Addr> vmAddrs;          // --vm-addr <addr>  (directa)
  bool vmScan = false;                // --vm-scan
  int vmDiffMs = 0;                   // --vm-diff <ms>
  double vmTol = 0.05;                // --vm-tol <x>
  int precision = 4;                  // --precision <n>

  // Referencias raydamage (--rd*). Independiente de los RVAs anteriores: no los modifica.
  RefQuery rd;
};

bool DumpPlayer(const Target& t, Addr obj, const Config& c);
int InspectDefault(const Target& t, const Config& c);
int RunChain(const Target& t, const Config& c);