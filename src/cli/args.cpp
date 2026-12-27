#include "cli/args.hpp"

#include <cctype>
#include <cerrno>
#include <cfloat>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <string>
#include <vector>

// ============================================================================
//  Configuración y CLI
// ============================================================================

bool ParseNumber(const std::string& str, int defaultBase, std::int64_t& out) {
  const char* s = str.c_str();
  bool neg = false;
  if (*s == '-') { neg = true; ++s; } else if (*s == '+') ++s;
  int base = defaultBase;
  if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
  // strtoull admite espacios, un segundo signo ("--5") y un segundo "0x": aquí se rechazan.
  const unsigned char first = static_cast<unsigned char>(*s);
  if (!(base == 16 ? std::isxdigit(first) : std::isdigit(first))) return false;
  if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) return false;
  char* end = nullptr;
  errno = 0;
  const unsigned long long v = std::strtoull(s, &end, base);
  if (errno != 0 || *end != '\0') return false;
  if (v > static_cast<unsigned long long>(std::numeric_limits<std::int64_t>::max())) return false;
  out = neg ? -static_cast<std::int64_t>(v) : static_cast<std::int64_t>(v);
  return true;
}

// Número real finito que ocupa toda la cadena.
static bool ParseReal(const char* s, double& out) {
  if (!*s || std::isspace(static_cast<unsigned char>(*s))) return false;
  char* end = nullptr;
  out = std::strtod(s, &end);
  return *end == '\0' && std::isfinite(out);
}

bool ParseOffsetList(const std::string& s, std::vector<std::int64_t>& out) {
  out.clear();
  std::size_t pos = 0;
  while (pos <= s.size()) {
    std::size_t c = s.find(',', pos);
    std::string tok = s.substr(pos, c == std::string::npos ? std::string::npos : c - pos);
    std::int64_t v = 0;
    if (!ParseNumber(tok, 16, v)) return false;
    out.push_back(v);
    if (c == std::string::npos) break;
    pos = c + 1;
  }
  return !out.empty();
}

void PrintUsage(const char* exe) {
  std::printf(
      "ac_mem_scanner - inspector de memoria externa SOLO LECTURA (AssaultCube / ac_client.exe)\n\n"
      "Uso: %s [opciones]\n\n"
      "Objetivo:\n"
      "  --proc <nombre>           proceso objetivo (def: ac_client.exe)\n"
      "  --version                 muestra la versión\n"
      "Estructuras (RVA = offset relativo a la base del módulo, en HEX):\n"
      "  --local <rva>             RVA del puntero a localplayer\n"
      "  --entlist <rva>           RVA del puntero al arreglo de entidades\n"
      "  --entcount <rva>          RVA del contador de entidades (int32)\n"
      "  --off-health <hex>  --off-armor <hex>  --off-pos <hex>  --off-name <hex>\n"
      "  --off-yaw <hex>  --off-pitch <hex>\n"
      "  --max-ents <n>            máximo de entidades a mostrar (decimal, def 32)\n"
      "  --no-entities             no recorrer la lista de entidades\n"
      "  --inspect | --skip-inspect  fuerza / omite el volcado de localplayer+entitylist\n"
      "View matrix (4x4 floats, 64 bytes):\n"
      "  --vm <rva>                valida la matriz en módulo+rva (repetible)\n"
      "  --vm-addr <dir_hex>       valida la matriz en una dirección directa (repetible)\n"
      "  --vm-scan                 busca candidatas (def: ámbito módulo; usa --scope all para todo)\n"
      "  --vm-diff <ms>            tras --vm-scan, espera y relee: marca cuáles cambian (mueve la cámara)\n"
      "  --vm-tol <x>              tolerancia de la firma MVP (def 0.05)\n"
      "  --precision <n>           decimales de los float: matriz, yaw/pitch y monitor (0-9, def 4)\n"
      "Referencias a raydamage (cadena / patrón / candidata + xrefs; SOLO LECTURA):\n"
      "  --rd                      busca la cadena 'raydamage' (atajo de --rd-str raydamage)\n"
      "  --rd-str <texto>          busca una cadena en el ámbito (ASCII/UTF-8)\n"
      "  --rd-wide                 además busca la cadena como UTF-16LE (con --rd / --rd-str)\n"
      "  --rd-pattern \"<aob>\"      patrón de bytes hex con comodines, p. ej. \"55 8B EC ?? 83 EC\"\n"
      "  --rd-rva <hex>            candidata (RVA): valida lectura, vuelca bytes y busca xrefs (repetible)\n"
      "  --rd-addr <dir_hex>       candidata (dirección directa) (repetible)\n"
      "  --rd-no-xref              no busca referencias (xrefs) a los hallazgos\n"
      "  --rd-xref-limit <n>       a cuántos hallazgos se les buscan xrefs (def 4, máx 64)\n"
      "  --rd-ctx <n>              bytes de contexto por hallazgo (0-256, def 16)\n"
      "  (ámbito: --scope module|all, def module; tope: --max-results)\n"
      "Pruebas ad-hoc:\n"
      "  --chain <rva> <o1,o2,..>  cadena: *(base+rva)+o1 -> *( )+o2 ... (valor en la dirección final)\n"
      "  --chain-type <t>          i32 | f32 | u8 | ptr | str  (def i32)\n"
      "  --regions                 lista regiones legibles (VirtualQueryEx)\n"
      "Escáner genérico:\n"
      "  --scan-i32 <valor>        busca enteros de 32 bits (decimal)\n"
      "  --scan-f32 <valor>        busca floats (tolerancia 0.001)\n"
      "  --scan-ref <dir_hex>      busca punteros que apuntan EXACTAMENTE a <dir>\n"
      "  --scan-range <lo> <hi>    busca punteros con valor en [lo, hi] (hex)\n"
      "  --scope module|all        ámbito (def: module para ref/range/vm-scan, all para i32/f32)\n"
      "  --max-results <n>         tope de resultados (def 100)\n"
      "Monitor de memoria (polling; SOLO LECTURA):\n"
      "  --monitor <rva> <ms>        monitoriza módulo+rva cada <ms> (i32 por defecto)\n"
      "  --monitor-addr <addr> <ms>  idem, con dirección absoluta (hex)\n"
      "  --monitor-type <t>          i32 | f32 | u8 | ptr  (def i32, solo monitor)\n"
      "  --monitor-changes <n>       parar tras N cambios (def 20, máx 1000; 0 = sin tope)\n"
      "                              en --monitor-ammo el valor por defecto es 0\n"
      "  --monitor-timeout <ms>      runtime máximo (def 60000, máx 600000; 0 = sin límite)\n"
      "                              Ctrl+C detiene el monitor y muestra el resumen\n"
      "  --monitor-ammo <ms>         monitoriza ammo del localplayer (requiere --off-ammo)\n"
      "  --off-ammo <hex>            offset de ammo (int32) dentro de playerent\n"
      "Todos los números hex aceptan prefijo 0x (opcional).\n\n"
      "Ejemplos:\n"
      "  %s\n"
      "  %s --vm-scan --vm-diff 5000\n"
      "  %s --vm 17DFD0 --precision 3\n"
      "  %s --vm-addr 0x00ABCDE0 --skip-inspect\n"
      "  %s --chain 17E0A8 EC --chain-type i32\n"
      "  %s --rd --rd-wide\n"
      "  %s --rd-rva 5A1B20 --rd-ctx 32\n"
      "  %s --rd-pattern \"55 8B EC 83 EC ?? 53\" --rd-xref-limit 8\n"
      "  %s --monitor 17E0A8 100 --monitor-changes 10 --monitor-timeout 30000\n"
      "  %s --monitor-ammo 50 --off-ammo 0x150\n",
      exe, exe, exe, exe, exe, exe, exe, exe, exe, exe, exe);
}

ParseOutcome ParseArgs(int argc, char** argv, Config& c) {
  auto fail = [](const char* flag, const char* why, const char* val) {
    std::fprintf(stderr, "[!] %s: %s: '%s'\n", flag, why, val);
    return ParseOutcome::Error;
  };
  auto need = [&](int i, int n) {
    if (i + n >= argc) { std::fprintf(stderr, "[!] Faltan argumentos para %s\n", argv[i]); return false; }
    return true;
  };
  auto num = [&](const char* flag, const char* val, int base, std::int64_t& out) {
    if (!ParseNumber(val, base, out)) { std::fprintf(stderr, "[!] Valor inválido para %s: '%s'\n", flag, val); return false; }
    return true;
  };
  // Decimal dentro de [lo, hi]; si no, dice cuál es el rango admitido.
  auto ranged = [&](const char* flag, const char* val, std::int64_t lo, std::int64_t hi, std::int64_t& out) {
    if (!num(flag, val, 10, out)) return false;
    if (out < lo || out > hi) {
      std::fprintf(stderr, "[!] %s debe estar en [%lld, %lld]: '%s'\n", flag, static_cast<long long>(lo),
                   static_cast<long long>(hi), val);
      return false;
    }
    return true;
  };
  // Dirección absoluta en hex, no menor que `lo`.
  auto address = [&](const char* flag, const char* val, std::int64_t lo, Addr& out) {
    std::int64_t x = 0;
    if (!num(flag, val, 16, x)) return false;
    if (x < lo) { std::fprintf(stderr, "[!] %s: dirección inválida: '%s'\n", flag, val); return false; }
    out = static_cast<Addr>(x);
    return true;
  };
  // Intervalo de un monitor: activa el monitor.
  auto interval = [&](const char* flag, const char* val) {
    std::int64_t ms = 0;
    if (!num(flag, val, 10, ms)) return false;
    if (ms < 1 || ms > 60000) { std::fprintf(stderr, "[!] %s: el intervalo debe estar en [1, 60000] ms: '%s'\n", flag, val); return false; }
    c.monitor.intervalMs = static_cast<std::size_t>(ms);
    c.monitor.enabled = true;
    return true;
  };
  constexpr std::int64_t kIntMax = std::numeric_limits<std::int32_t>::max();
  constexpr std::int64_t kIntMin = std::numeric_limits<std::int32_t>::min();
  bool monRva = false, monAbs = false, monAmmo = false, monChangesSet = false;

  // Opciones con un único offset/RVA en hex.
  const struct { const char* flag; std::int64_t* out; } hexFields[] = {
      {"--local", &c.localPlayerRva},   {"--entlist", &c.entListRva},   {"--entcount", &c.entCountRva},
      {"--off-health", &c.offHealth},   {"--off-armor", &c.offArmor},   {"--off-pos", &c.offPos},
      {"--off-name", &c.offName},       {"--off-yaw", &c.offYaw},       {"--off-pitch", &c.offPitch},
      {"--off-ammo", &c.offAmmo},
  };

  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    std::int64_t v = 0;
    Addr abs = 0;

    bool isHexField = false;
    for (const auto& field : hexFields) {
      if (a != field.flag) continue;
      if (!need(i, 1) || !num(field.flag, argv[i + 1], 16, *field.out)) return ParseOutcome::Error;
      ++i;
      isHexField = true;
      break;
    }
    if (isHexField) continue;

    if (a == "-h" || a == "--help") return ParseOutcome::Help;
    else if (a == "--version")     return ParseOutcome::Version;
    else if (a == "--proc")        { if (!need(i, 1)) return ParseOutcome::Error; c.procName = argv[++i]; }
    else if (a == "--max-ents")    { if (!need(i, 1) || !ranged("--max-ents", argv[i + 1], 0, 4096, v)) return ParseOutcome::Error; c.maxEnts = static_cast<int>(v); ++i; }
    else if (a == "--max-results") { if (!need(i, 1) || !ranged("--max-results", argv[i + 1], 1, kIntMax, v)) return ParseOutcome::Error; c.maxResults = static_cast<std::size_t>(v); ++i; }
    else if (a == "--no-entities") c.noEntities = true;
    else if (a == "--inspect")      c.forceInspect = true;
    else if (a == "--skip-inspect") c.skipInspect = true;
    else if (a == "--regions")     c.listRegions = true;
    else if (a == "--vm")          { if (!need(i, 1) || !num("--vm", argv[i + 1], 16, v)) return ParseOutcome::Error; c.vmRvas.push_back(v); ++i; }
    else if (a == "--vm-addr")     { if (!need(i, 1) || !address("--vm-addr", argv[i + 1], 1, abs)) return ParseOutcome::Error; c.vmAddrs.push_back(abs); ++i; }
    else if (a == "--vm-scan")     c.vmScan = true;
    else if (a == "--vm-diff")     { if (!need(i, 1) || !ranged("--vm-diff", argv[i + 1], 1, 600000, v)) return ParseOutcome::Error; c.vmDiffMs = static_cast<int>(v); ++i; }
    else if (a == "--vm-tol") {
      if (!need(i, 1)) return ParseOutcome::Error;
      double x = 0;
      if (!ParseReal(argv[i + 1], x) || !(x > 0.0 && x <= 0.5)) return fail("--vm-tol", "debe estar en (0, 0.5]", argv[i + 1]);
      c.vmTol = x; ++i;
    }
    else if (a == "--precision")   { if (!need(i, 1) || !ranged("--precision", argv[i + 1], 0, 9, v)) return ParseOutcome::Error; c.precision = static_cast<int>(v); ++i; }
    // ---- Referencias raydamage ------------------------------------------------
    // Las opciones de consulta (--rd, --rd-str, --rd-pattern, --rd-rva, --rd-addr) activan el
    // módulo; los modificadores (--rd-wide, --rd-no-xref, --rd-xref-limit, --rd-ctx) no.
    else if (a == "--rd")          { c.rd.enabled = true; if (c.rd.text.empty()) c.rd.text = kDefaultRefText; }
    else if (a == "--rd-str")      { if (!need(i, 1)) return ParseOutcome::Error; c.rd.text = argv[++i];
                                     if (c.rd.text.empty()) { std::fprintf(stderr, "[!] --rd-str: cadena vacía\n"); return ParseOutcome::Error; }
                                     c.rd.enabled = true; }
    else if (a == "--rd-wide")     c.rd.wide = true;
    else if (a == "--rd-no-xref")  c.rd.followRefs = false;
    else if (a == "--rd-pattern") {
      if (!need(i, 1)) return ParseOutcome::Error;
      std::string err;
      if (!ParseHexPattern(argv[i + 1], c.rd.pattern, err)) {
        std::fprintf(stderr, "[!] --rd-pattern inválido: %s\n", err.c_str());
        return ParseOutcome::Error;
      }
      c.rd.patternText = argv[++i];
      c.rd.enabled = true;
    }
    else if (a == "--rd-rva") {
      if (!need(i, 1) || !num("--rd-rva", argv[i + 1], 16, v)) return ParseOutcome::Error;
      if (v < 0) return fail("--rd-rva", "la RVA no puede ser negativa", argv[i + 1]);
      c.rd.rvas.push_back(v); c.rd.enabled = true; ++i;
    }
    else if (a == "--rd-addr")     { if (!need(i, 1) || !address("--rd-addr", argv[i + 1], 1, abs)) return ParseOutcome::Error; c.rd.addrs.push_back(abs); c.rd.enabled = true; ++i; }
    else if (a == "--rd-ctx")      { if (!need(i, 1) || !ranged("--rd-ctx", argv[i + 1], 0, 256, v)) return ParseOutcome::Error; c.rd.ctxBytes = static_cast<std::size_t>(v); ++i; }
    else if (a == "--rd-xref-limit") { if (!need(i, 1) || !ranged("--rd-xref-limit", argv[i + 1], 0, 64, v)) return ParseOutcome::Error; c.rd.xrefTargets = static_cast<std::size_t>(v); ++i; }
    // ---- Cadenas y escáner ----------------------------------------------------
    else if (a == "--chain") {
      if (!need(i, 2) || !num("--chain", argv[i + 1], 16, c.chainRva)) return ParseOutcome::Error;
      if (!ParseOffsetList(argv[i + 2], c.chainOffs)) { std::fprintf(stderr, "[!] Lista de offsets inválida: '%s'\n", argv[i + 2]); return ParseOutcome::Error; }
      c.haveChain = true; i += 2;
    }
    else if (a == "--chain-type") {
      if (!need(i, 1)) return ParseOutcome::Error;
      c.chainType = argv[++i];
      if (c.chainType != "i32" && c.chainType != "f32" && c.chainType != "u8" && c.chainType != "ptr" && c.chainType != "str")
        return fail("--chain-type", "debe ser i32|f32|u8|ptr|str", c.chainType.c_str());
    }
    else if (a == "--scan-i32") {
      if (!need(i, 1) || !num("--scan-i32", argv[i + 1], 10, v)) return ParseOutcome::Error;
      // En hex se admite el patrón de 32 bits completo (0xFFFFFFFF); en decimal, el rango con signo.
      const bool hex = std::string(argv[i + 1]).find_first_of("xX") != std::string::npos;
      if (v < kIntMin || v > (hex ? 0xFFFFFFFFll : kIntMax)) return fail("--scan-i32", "no cabe en 32 bits", argv[i + 1]);
      c.scanI32 = v; c.scan = Config::Scan::I32; ++i;
    }
    else if (a == "--scan-f32") {
      if (!need(i, 1)) return ParseOutcome::Error;
      double x = 0;
      if (!ParseReal(argv[i + 1], x) || std::fabs(x) > FLT_MAX) return fail("--scan-f32", "valor inválido", argv[i + 1]);
      c.scanF32 = x;
      c.scan = Config::Scan::F32;
      ++i;
    }
    else if (a == "--scan-ref")    { if (!need(i, 1) || !address("--scan-ref", argv[i + 1], 0, abs)) return ParseOutcome::Error; c.scanLo = c.scanHi = abs; c.scan = Config::Scan::Ref; ++i; }
    else if (a == "--scan-range") {
      Addr lo = 0, hi = 0;
      if (!need(i, 2) || !address("--scan-range", argv[i + 1], 0, lo) || !address("--scan-range", argv[i + 2], 0, hi)) return ParseOutcome::Error;
      if (lo > hi) { std::fprintf(stderr, "[!] --scan-range: lo > hi\n"); return ParseOutcome::Error; }
      c.scanLo = lo; c.scanHi = hi; c.scan = Config::Scan::Range; i += 2;
    }
    // ---- Monitor -----------------------------------------------------------
    // --monitor, --monitor-addr y --monitor-ammo lo activan; el resto solo lo modifica.
    else if (a == "--monitor") {
      if (!need(i, 2) || !num("--monitor", argv[i + 1], 16, v) || !interval("--monitor", argv[i + 2])) return ParseOutcome::Error;
      c.monitor.addr = static_cast<Addr>(v); monRva = true; i += 2;
    }
    else if (a == "--monitor-addr") {
      // Se admite 0x0: la lectura falla con "[!] read failed" y el monitor se detiene.
      if (!need(i, 2) || !address("--monitor-addr", argv[i + 1], 0, abs) || !interval("--monitor-addr", argv[i + 2])) return ParseOutcome::Error;
      c.monitor.addr = abs; monAbs = true; i += 2;
    }
    else if (a == "--monitor-ammo") {
      if (!need(i, 1) || !interval("--monitor-ammo", argv[i + 1])) return ParseOutcome::Error;
      monAmmo = true; ++i;
    }
    else if (a == "--monitor-type") {
      if (!need(i, 1)) return ParseOutcome::Error;
      const std::string ty = argv[++i];
      if (ty == "i32") c.monitor.type = MonitorType::I32;
      else if (ty == "f32") c.monitor.type = MonitorType::F32;
      else if (ty == "u8") c.monitor.type = MonitorType::U8;
      else if (ty == "ptr") c.monitor.type = MonitorType::Ptr;
      else return fail("--monitor-type", "debe ser i32|f32|u8|ptr", ty.c_str());
    }
    else if (a == "--monitor-changes") {
      if (!need(i, 1) || !ranged("--monitor-changes", argv[i + 1], 0, 1000, v)) return ParseOutcome::Error;
      c.monitor.maxChanges = static_cast<std::size_t>(v); monChangesSet = true; ++i;
    }
    else if (a == "--monitor-timeout") {
      if (!need(i, 1) || !ranged("--monitor-timeout", argv[i + 1], 0, 600000, v)) return ParseOutcome::Error;
      c.monitor.timeoutMs = static_cast<int>(v); ++i;
    }
    else if (a == "--scope") {
      if (!need(i, 1)) return ParseOutcome::Error;
      const std::string s = argv[++i];
      if (s == "module") c.scope = 0; else if (s == "all") c.scope = 1;
      else { std::fprintf(stderr, "[!] --scope debe ser module|all\n"); return ParseOutcome::Error; }
    }
    else { std::fprintf(stderr, "[!] Opción desconocida: %s\n", a.c_str()); return ParseOutcome::Error; }
  }
  if (c.forceInspect && c.skipInspect) {
    std::fprintf(stderr, "[!] --inspect y --skip-inspect son mutuamente excluyentes\n");
    return ParseOutcome::Error;
  }
  if (monRva && monAbs) {
    std::fprintf(stderr, "[!] --monitor y --monitor-addr son mutuamente excluyentes\n");
    return ParseOutcome::Error;
  }
  if (monAmmo && (monRva || monAbs)) {
    std::fprintf(stderr, "[!] --monitor-ammo no se puede combinar con --monitor ni --monitor-addr\n");
    return ParseOutcome::Error;
  }
  if (monAmmo && c.offAmmo == 0) {
    std::fprintf(stderr, "[!] --monitor-ammo requiere --off-ammo <hex> (valor 0x0 no permitido).\n");
    return ParseOutcome::Error;
  }
  // Vigilando disparos no interesa parar a los 20 cambios: un cargador ya puede tener más.
  if (monAmmo && !monChangesSet) c.monitor.maxChanges = 0;
  c.monitor.isRva = monRva;
  c.monitor.isAmmo = monAmmo;
  return ParseOutcome::Run;
}
