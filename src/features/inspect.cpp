#include "features/inspect.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>

#include "core/memory.hpp"
#include "core/ptrchain.hpp"
#include "platform/format.hpp"

// ============================================================================
//  Volcado de un playerent
// ============================================================================

template <class T>
static bool Field(const Target& t, Addr addr, const char* label, T& out) {
  ReadResult r = ReadValue(t, addr, out);
  if (!r.ok()) {
    std::printf("    %-8s @ %s -> FALLO: %s\n", label, H(t, addr).c_str(), WhyFailed(t, addr, r).c_str());
    return false;
  }
  return true;
}

namespace {

// Ángulo float: se imprime tal cual y se avisa si no es finito o sale de [lo, hi].
bool DumpAngle(const Target& t, Addr obj, std::int64_t off, const char* label,
               const char* rangeHint, double lo, double hi, int precision) {
  const Addr addr = obj + off;
  float raw = 0;
  if (!Field(t, addr, label, raw)) return false;
  const double v = static_cast<double>(raw);
  const bool sane = std::isfinite(v) && v >= lo && v <= hi;
  std::printf("    %-8s @ %s = %.*f", label, H(t, addr).c_str(), precision, v);
  if (!sane) std::printf("   [!] fuera de rango típico %s: ¿offset/versión incorrectos?", rangeHint);
  std::printf("\n");
  return sane;
}

}  // namespace

bool DumpPlayer(const Target& t, Addr obj, const Config& c) {
  bool ok = true;

  std::int32_t health = 0, armor = 0;
  if (Field(t, obj + c.offHealth, "health", health)) {
    std::printf("    health   @ %s = %d%s\n", H(t, obj + c.offHealth).c_str(), health,
                (health < -200 || health > 1000) ? "   [!] valor atípico: ¿offset/versión incorrectos?" : "");
    std::printf("    %-8s @ %s = %s\n", "alive", H(t, obj + c.offHealth).c_str(), health > 0 ? "yes" : "no");
  } else ok = false;

  if (Field(t, obj + c.offArmor, "armor", armor)) {
    std::printf("    armor    @ %s = %d%s\n", H(t, obj + c.offArmor).c_str(), armor,
                (armor < -200 || armor > 1000) ? "   [!] valor atípico" : "");
  } else ok = false;

  float pos[3] = {0, 0, 0};
  ReadResult rp = ReadBytes(t, obj + c.offPos, pos, sizeof pos);
  if (rp.ok()) {
    bool sane = std::isfinite(pos[0]) && std::isfinite(pos[1]) && std::isfinite(pos[2]) &&
                std::fabs(pos[0]) < 1e6f && std::fabs(pos[1]) < 1e6f && std::fabs(pos[2]) < 1e6f;
    std::printf("    pos(xyz) @ %s = (%.3f, %.3f, %.3f)%s\n", H(t, obj + c.offPos).c_str(), static_cast<double>(pos[0]),
                static_cast<double>(pos[1]), static_cast<double>(pos[2]),
                sane ? "" : "   [!] floats no finitos/enormes: ¿offset incorrecto?");
  } else {
    std::printf("    pos(xyz) @ %s -> FALLO: %s\n", H(t, obj + c.offPos).c_str(), WhyFailed(t, obj + c.offPos, rp).c_str());
    ok = false;
  }

  if (!DumpAngle(t, obj, c.offYaw,   "yaw",   "[0, 360]",       0.0, 360.0, c.precision)) ok = false;
  if (!DumpAngle(t, obj, c.offPitch, "pitch", "[-90, 90]",   -90.0,   90.0, c.precision)) ok = false;

  char name[17] = {};
  ReadResult rn = ReadBytes(t, obj + c.offName, name, 16);
  if (rn.ok()) {
    name[16] = '\0';
    for (char* p = name; *p; ++p) if (static_cast<unsigned char>(*p) < 0x20 || static_cast<unsigned char>(*p) > 0x7E) *p = '?';
    std::printf("    name     @ %s = \"%s\"\n", H(t, obj + c.offName).c_str(), name);
  } else {
    std::printf("    name     @ %s -> FALLO: %s\n", H(t, obj + c.offName).c_str(), WhyFailed(t, obj + c.offName, rn).c_str());
    ok = false;
  }
  return ok;
}

int InspectDefault(const Target& t, const Config& c) {
  int problems = 0;

  // ---- localplayer -------------------------------------------------------
  Section("localplayer");
  const Addr lpSlot = t.modBase + c.localPlayerRva;
  std::printf("Puntero almacenado en %s  (%s)\n", H(t, lpSlot).c_str(), Rel(t, lpSlot).c_str());
  Addr lp = 0;
  if (DerefChain(t, lpSlot, {0}, lp)) {
    std::printf("  localplayer = %s\n", H(t, lp).c_str());
    if (!DumpPlayer(t, lp, c)) ++problems;
  } else {
    ++problems;
  }

  if (c.noEntities) return problems ? 1 : 0;

  // ---- entitylist --------------------------------------------------------
  Section("entitylist");
  const Addr listSlot = t.modBase + c.entListRva;
  const Addr cntSlot  = t.modBase + c.entCountRva;
  std::printf("Puntero al arreglo en %s  (%s)\n", H(t, listSlot).c_str(), Rel(t, listSlot).c_str());
  Addr arr = 0;
  const bool arrOk = DerefChain(t, listSlot, {0}, arr);
  if (!arrOk) ++problems;

  std::int32_t count = 0;
  ReadResult rc = ReadValue(t, cntSlot, count);
  if (!rc.ok()) {
    std::printf("Contador @ %s -> FALLO: %s\n", H(t, cntSlot).c_str(), WhyFailed(t, cntSlot, rc).c_str());
    ++problems;
  } else {
    std::printf("Contador @ %s (%s) = %d\n", H(t, cntSlot).c_str(), Rel(t, cntSlot).c_str(), count);
    if (count < 0 || count > 4096) {
      std::printf("  [!] contador sospechoso; ¿RVA/versión incorrectos? No se recorrerá la lista.\n");
      ++problems;
      count = 0;
    }
  }

  if (arrOk && rc.ok() && count > 0) {
    const int n = std::min(count, c.maxEnts);
    if (n < count) std::printf("  (mostrando %d de %d por --max-ents)\n", n, count);
    for (int i = 0; i < n; ++i) {
      const Addr slot = arr + static_cast<Addr>(i) * t.ptrSize;
      Addr ent = 0;
      ReadResult re = ReadPtr(t, slot, ent);
      std::printf("  [%d] slot %s -> ", i, H(t, slot).c_str());
      if (!re.ok()) { std::printf("FALLO: %s\n", WhyFailed(t, slot, re).c_str()); ++problems; continue; }
      if (ent == 0) { std::printf("0x0 (slot vacío; normal, p. ej. el índice 0 suele estar reservado)\n"); continue; }
      if (!Plausible(t, ent)) { std::printf("%s (no es un puntero válido)\n", H(t, ent).c_str()); ++problems; continue; }
      std::printf("%s%s\n", H(t, ent).c_str(), ent == lp ? "  <-- coincide con localplayer" : "");
      if (!DumpPlayer(t, ent, c)) ++problems;
    }
  } else if (arrOk && rc.ok()) {
    std::printf("  La lista está vacía (0 entidades).\n");
  }
  return problems ? 1 : 0;
}

int RunChain(const Target& t, const Config& c) {
  Section("cadena personalizada");
  const Addr start = t.modBase + c.chainRva;
  std::printf("Inicio: %s  (%s)\n", H(t, start).c_str(), Rel(t, start).c_str());
  Addr fin = 0;
  if (!DerefChain(t, start, c.chainOffs, fin)) return 1;
  std::printf("  Dirección final = %s\n", H(t, fin).c_str());

  const std::string& ty = c.chainType;
  ReadResult r;
  if (ty == "i32")      { std::int32_t v = 0;  r = ReadValue(t, fin, v); if (r.ok()) std::printf("  i32 = %d (0x%X)\n", v, static_cast<unsigned>(v)); }
  else if (ty == "f32") { float v = 0;         r = ReadValue(t, fin, v); if (r.ok()) std::printf("  f32 = %f\n", static_cast<double>(v)); }
  else if (ty == "u8")  { std::uint8_t v = 0;  r = ReadValue(t, fin, v); if (r.ok()) std::printf("  u8  = %u (0x%02X)\n", v, v); }
  else if (ty == "ptr") { Addr v = 0;          r = ReadPtr(t, fin, v);   if (r.ok()) std::printf("  ptr = %s %s\n", H(t, v).c_str(), v == 0 ? "(nulo)" : ""); }
  else if (ty == "str") {
    char b[33] = {};
    r = ReadBytes(t, fin, b, 32);
    if (r.ok()) {
      for (char* p = b; *p; ++p) if (static_cast<unsigned char>(*p) < 0x20 || static_cast<unsigned char>(*p) > 0x7E) *p = '?';
      std::printf("  str = \"%s\"\n", b);
    }
  } else {
    std::fprintf(stderr, "[!] --chain-type desconocido: %s\n", ty.c_str());
    return 2;
  }
  if (!r.ok()) {
    std::printf("  FALLO al leer el valor final: %s\n", WhyFailed(t, fin, r).c_str());
    return 1;
  }
  return 0;
}