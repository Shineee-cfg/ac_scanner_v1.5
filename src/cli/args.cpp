#include "cli/args.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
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
  if (!*s) return false;
  char* end = nullptr;
  errno = 0;
  unsigned long long v = std::strtoull(s, &end, base);
  if (errno != 0 || *end != '\0') return false;
  out = neg ? -static_cast<std::int64_t>(v) : static_cast<std::int64_t>(v);
  return true;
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
      "  --precision <n>           decimales al imprimir la matriz (0-9, def 4)\n"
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
      "Todos los números hex aceptan prefijo 0x (opcional).\n\n"
      "Ejemplos:\n"
      "  %s\n"
      "  %s --vm-scan --vm-diff 5000\n"
      "  %s --vm 17DFD0 --precision 3\n"
      "  %s --vm-addr 0x00ABCDE0 --skip-inspect\n"
      "  %s --chain 17E0A8 0,EC --chain-type i32\n"
      "  %s --rd --rd-wide\n"
      "  %s --rd-rva 5A1B20 --rd-ctx 32\n"
      "  %s --rd-pattern \"55 8B EC 83 EC ?? 53\" --rd-xref-limit 8\n",
      exe, exe, exe, exe, exe, exe, exe, exe, exe);
}

ParseOutcome ParseArgs(int argc, char** argv, Config& c) {
  auto need = [&](int i, int n) {
    if (i + n >= argc) { std::fprintf(stderr, "[!] Faltan argumentos para %s\n", argv[i]); return false; }
    return true;
  };
  auto num = [&](const char* flag, const char* val, int base, std::int64_t& out) {
    if (!ParseNumber(val, base, out)) { std::fprintf(stderr, "[!] Valor inválido para %s: '%s'\n", flag, val); return false; }
    return true;
  };
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    std::int64_t v = 0;
    if (a == "-h" || a == "--help") return ParseOutcome::Help;
    else if (a == "--proc")        { if (!need(i, 1)) return ParseOutcome::Error; c.procName = argv[++i]; }
    else if (a == "--local")       { if (!need(i, 1) || !num("--local", argv[i + 1], 16, v)) return ParseOutcome::Error; c.localPlayerRva = v; ++i; }
    else if (a == "--entlist")     { if (!need(i, 1) || !num("--entlist", argv[i + 1], 16, v)) return ParseOutcome::Error; c.entListRva = v; ++i; }
    else if (a == "--entcount")    { if (!need(i, 1) || !num("--entcount", argv[i + 1], 16, v)) return ParseOutcome::Error; c.entCountRva = v; ++i; }
    else if (a == "--off-health")  { if (!need(i, 1) || !num("--off-health", argv[i + 1], 16, v)) return ParseOutcome::Error; c.offHealth = v; ++i; }
    else if (a == "--off-armor")   { if (!need(i, 1) || !num("--off-armor", argv[i + 1], 16, v)) return ParseOutcome::Error; c.offArmor = v; ++i; }
    else if (a == "--off-pos")     { if (!need(i, 1) || !num("--off-pos", argv[i + 1], 16, v)) return ParseOutcome::Error; c.offPos = v; ++i; }
    else if (a == "--off-name")    { if (!need(i, 1) || !num("--off-name", argv[i + 1], 16, v)) return ParseOutcome::Error; c.offName = v; ++i; }
    else if (a == "--off-yaw")     { if (!need(i, 1) || !num("--off-yaw", argv[i + 1], 16, v)) return ParseOutcome::Error; c.offYaw = v; ++i; }
    else if (a == "--off-pitch")   { if (!need(i, 1) || !num("--off-pitch", argv[i + 1], 16, v)) return ParseOutcome::Error; c.offPitch = v; ++i; }
    else if (a == "--max-ents")    { if (!need(i, 1) || !num("--max-ents", argv[i + 1], 10, v) || v < 0) return ParseOutcome::Error; c.maxEnts = static_cast<int>(v); ++i; }
    else if (a == "--max-results") { if (!need(i, 1) || !num("--max-results", argv[i + 1], 10, v) || v <= 0) return ParseOutcome::Error; c.maxResults = static_cast<std::size_t>(v); ++i; }
    else if (a == "--no-entities") c.noEntities = true;
    else if (a == "--inspect")      c.forceInspect = true;
    else if (a == "--skip-inspect") c.skipInspect = true;
    else if (a == "--regions")     c.listRegions = true;
    else if (a == "--vm")          { if (!need(i, 1) || !num("--vm", argv[i + 1], 16, v)) return ParseOutcome::Error; c.vmRvas.push_back(v); ++i; }
    else if (a == "--vm-addr")     { if (!need(i, 1) || !num("--vm-addr", argv[i + 1], 16, v) || v <= 0) return ParseOutcome::Error; c.vmAddrs.push_back(static_cast<Addr>(v)); ++i; }
    else if (a == "--vm-scan")     c.vmScan = true;
    else if (a == "--vm-diff")     { if (!need(i, 1) || !num("--vm-diff", argv[i + 1], 10, v) || v <= 0 || v > 600000) return ParseOutcome::Error; c.vmDiffMs = static_cast<int>(v); ++i; }
    else if (a == "--vm-tol") {
      if (!need(i, 1)) return ParseOutcome::Error;
      char* end = nullptr;
      double x = std::strtod(argv[i + 1], &end);
      if (*end != '\0' || !(x > 0.0 && x <= 0.5)) { std::fprintf(stderr, "[!] --vm-tol debe estar en (0, 0.5]\n"); return ParseOutcome::Error; }
      c.vmTol = x; ++i;
    }
    else if (a == "--precision")   { if (!need(i, 1) || !num("--precision", argv[i + 1], 10, v) || v < 0 || v > 9) return ParseOutcome::Error; c.precision = static_cast<int>(v); ++i; }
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
    else if (a == "--rd-rva")      { if (!need(i, 1) || !num("--rd-rva", argv[i + 1], 16, v) || v < 0) return ParseOutcome::Error; c.rd.rvas.push_back(v); c.rd.enabled = true; ++i; }
    else if (a == "--rd-addr")     { if (!need(i, 1) || !num("--rd-addr", argv[i + 1], 16, v) || v <= 0) return ParseOutcome::Error; c.rd.addrs.push_back(static_cast<Addr>(v)); c.rd.enabled = true; ++i; }
    else if (a == "--rd-ctx")      { if (!need(i, 1) || !num("--rd-ctx", argv[i + 1], 10, v) || v < 0 || v > 256) return ParseOutcome::Error; c.rd.ctxBytes = static_cast<std::size_t>(v); ++i; }
    else if (a == "--rd-xref-limit") { if (!need(i, 1) || !num("--rd-xref-limit", argv[i + 1], 10, v) || v < 0 || v > 64) return ParseOutcome::Error; c.rd.xrefTargets = static_cast<std::size_t>(v); ++i; }
    else if (a == "--chain") {
      if (!need(i, 2) || !num("--chain", argv[i + 1], 16, c.chainRva)) return ParseOutcome::Error;
      if (!ParseOffsetList(argv[i + 2], c.chainOffs)) { std::fprintf(stderr, "[!] Lista de offsets inválida: '%s'\n", argv[i + 2]); return ParseOutcome::Error; }
      c.haveChain = true; i += 2;
    }
    else if (a == "--chain-type")  { if (!need(i, 1)) return ParseOutcome::Error; c.chainType = argv[++i]; }
    else if (a == "--scan-i32")    { if (!need(i, 1) || !num("--scan-i32", argv[i + 1], 10, c.scanI32)) return ParseOutcome::Error; c.scan = Config::Scan::I32; ++i; }
    else if (a == "--scan-f32") {
      if (!need(i, 1)) return ParseOutcome::Error;
      char* end = nullptr;
      double x = std::strtod(argv[i + 1], &end);
      if (*end != '\0') {
        std::fprintf(stderr, "[!] --scan-f32: valor inválido '%s'\n", argv[i + 1]);
        return ParseOutcome::Error;
      }
      c.scanF32 = x;
      c.scan = Config::Scan::F32;
      ++i;
    }
    else if (a == "--scan-ref")    { if (!need(i, 1) || !num("--scan-ref", argv[i + 1], 16, v)) return ParseOutcome::Error; c.scanLo = c.scanHi = static_cast<Addr>(v); c.scan = Config::Scan::Ref; ++i; }
    else if (a == "--scan-range") {
      std::int64_t lo = 0, hi = 0;
      if (!need(i, 2) || !num("--scan-range", argv[i + 1], 16, lo) || !num("--scan-range", argv[i + 2], 16, hi)) return ParseOutcome::Error;
      if (lo > hi) { std::fprintf(stderr, "[!] --scan-range: lo > hi\n"); return ParseOutcome::Error; }
      c.scanLo = static_cast<Addr>(lo); c.scanHi = static_cast<Addr>(hi); c.scan = Config::Scan::Range; i += 2;
    }
    else if (a == "--scope") {
      if (!need(i, 1)) return ParseOutcome::Error;
      std::string s = argv[++i];
      if (s == "module") c.scope = 0; else if (s == "all") c.scope = 1;
      else { std::fprintf(stderr, "[!] --scope debe ser module|all\n"); return ParseOutcome::Error; }
    }
    else { std::fprintf(stderr, "[!] Opción desconocida: %s\n", a.c_str()); return ParseOutcome::Error; }
  }
  if (c.forceInspect && c.skipInspect) {
    std::fprintf(stderr, "[!] --inspect y --skip-inspect son mutuamente excluyentes\n");
    return ParseOutcome::Error;
  }
  return ParseOutcome::Run;
}