#pragma once

#include "core/target.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

struct Config;  // definido en features/inspect.hpp (lo usa RunRefQuery)

// ============================================================================
//  MÓDULO REFERENCIAS (raydamage) - parte 1: núcleo puro (sin Win32)
// ============================================================================
// Todo lo de esta parte opera sobre buffers del HOST: no toca el proceso objetivo.
// Por eso se puede probar de forma aislada (ver marcas BEGIN/END_REF_PURE).
//
// Tres tipos de consulta comparten el mismo motor:
//   - cadena  : bytes ASCII (o UTF-16LE) de un nombre -> BytePattern sin comodines
//   - patrón  : "55 8B EC ?? 83 EC" -> BytePattern con máscara
//   - xrefs   : quién referencia una dirección (puntero absoluto, call/jmp/jcc rel32,
//               y en x64 un disp32 RIP-relativo)

// BEGIN_REF_PURE

struct BytePattern {
  std::vector<std::uint8_t> bytes;
  std::vector<std::uint8_t> mask;  // 0xFF = comparar, 0x00 = comodín
  std::size_t size() const { return bytes.size(); }
  bool empty() const { return bytes.empty(); }
};

inline constexpr std::size_t kMaxPatternLen = 256;
inline constexpr std::size_t kBranchOverlap = 5;  // 0F 8x rel32 ocupa 6 bytes -> solape de 5
inline constexpr std::size_t kPageSize = 0x1000;  // granularidad con la que se salta una zona ilegible

// Acepta "8B 45 ?? 50", "8B45??50" y "8B ? 50" ('?' o '??' = comodín de un byte).
bool ParseHexPattern(const std::string& text, BytePattern& out, std::string& err);

// Cadena -> patrón exacto. wide=true genera UTF-16LE (solo ASCII).
bool PatternFromString(const std::string& s, bool wide, BytePattern& out, std::string& err);

// Valor de puntero little-endian de `ptrSize` bytes (4 u 8) como patrón exacto.
BytePattern PatternFromAddr(std::uint64_t v, std::size_t ptrSize);

bool MatchAt(const std::uint8_t* p, const BytePattern& pat);

// ---- Recorrido por bloques con solape -------------------------------------
// ReadFn devuelve los bytes realmente leídos (lectura parcial permitida).
using ReadFn = std::function<std::size_t(std::uint64_t, void*, std::size_t)>;
// El callback evalúa SOLO las posiciones i < posLimit de buf (con `got` bytes válidos).
// Las posiciones restantes se reevalúan en el bloque siguiente gracias al solape, de modo
// que no hay huecos ni duplicados. Devuelve false para detener el recorrido.
using ChunkFn = std::function<bool(std::uint64_t base, const std::uint8_t* buf, std::size_t got, std::size_t posLimit)>;

bool WalkChunks(std::uint64_t cur, std::uint64_t end, std::size_t chunk, std::size_t overlap, std::size_t page,
                std::vector<std::uint8_t>& buf, const ReadFn& rd, std::uint64_t& scanned, const ChunkFn& cb);

// ---- Búsqueda de patrón dentro de un buffer --------------------------------
bool ScanBufPattern(const std::uint8_t* buf, std::size_t got, std::size_t posLimit, const BytePattern& pat,
                    std::uint64_t base, const std::function<bool(std::uint64_t)>& onHit);

// ---- Referencias por salto/llamada relativa (rel32) -------------------------
enum class BranchKind { Call, Jmp, Jcc };
struct BranchHit {
  std::uint64_t at = 0;
  BranchKind kind = BranchKind::Call;
  unsigned len = 0;
};

// E8 rel32 (call), E9 rel32 (jmp), 0F 80..8F rel32 (jcc). destino = inicio + longitud + rel32.
bool ScanBufRel(const std::uint8_t* buf, std::size_t got, std::size_t posLimit, std::uint64_t base,
                std::uint64_t target, std::uint64_t addrMask, const std::function<bool(const BranchHit&)>& onHit);

// x64: disp32 RIP-relativo. destino = (dirección tras el disp32) + disp32. Heurística: asume que el
// disp32 es el último campo de la instrucción (lea/mov sin inmediato). Reporta la dirección del disp32.

bool ScanBufRipRel(const std::uint8_t* buf, std::size_t got, std::size_t posLimit, std::uint64_t base,
                   std::uint64_t target, const std::function<bool(std::uint64_t)>& onHit);

// ---- Pista informativa: ¿los primeros bytes parecen el inicio de una función? ----
const char* PrologueHint(const std::uint8_t* b, std::size_t n, std::size_t ptrSize);

// END_REF_PURE

// ============================================================================
//  MÓDULO REFERENCIAS (raydamage) - parte 2: consulta y resultado estructurado
// ============================================================================
// Flujo:  RefQuery (qué buscar)  ->  BuildRefReport()  ->  RefReport (resultado)  ->  PrintRefReport()
// Ninguna función de esta parte imprime: devuelven datos. Los fallos de lectura se
// capturan con ReadResult/WhyFailed y se guardan como texto en el resultado.

inline constexpr const char* kDefaultRefText = "raydamage";
inline constexpr std::size_t kCtxBeforeRef = 4;  // bytes previos que se muestran en xrefs por puntero (ver el opcode)

struct RefQuery {
  bool enabled = false;
  std::string text;                 // --rd / --rd-str
  bool wide = false;                // --rd-wide (UTF-16LE además de ASCII)
  std::string patternText;          // --rd-pattern (texto original, para mostrar)
  BytePattern pattern;              // patrón ya validado
  std::vector<std::int64_t> rvas;   // --rd-rva  (relativas al módulo)
  std::vector<Addr> addrs;          // --rd-addr (directas)
  bool followRefs = true;           // --rd-no-xref lo desactiva
  std::size_t xrefTargets = 4;      // --rd-xref-limit: a cuántos hallazgos se les buscan xrefs
  std::size_t ctxBytes = 16;        // --rd-ctx
};

enum class RefKind { StringAscii, StringWide, Pattern, Candidate, AbsPointer, CallRel, JmpRel, JccRel, RipRel };

struct RefFinding {
  RefKind kind = RefKind::Pattern;
  Addr addr = 0;                    // dirección del hallazgo
  Addr target = 0;                  // (xrefs) dirección que referencia
  Addr ctxAddr = 0;                 // dirección inicial de `bytes`
  std::vector<std::uint8_t> bytes;  // contexto leído (puede quedar truncado)
  std::string ctxError;             // motivo (WhyFailed) si el contexto no se pudo leer entero
  bool xrefsSearched = false;
  bool xrefsTruncated = false;
  std::string xrefNote;             // motivo por el que no se buscaron xrefs
  std::vector<RefFinding> xrefs;    // quién referencia este hallazgo
};

enum class SectionStatus { Found, NotFound, Failed };

struct RefSection {
  std::string title;
  SectionStatus status = SectionStatus::NotFound;
  std::string reason;               // motivo del fallo (status == Failed)
  std::vector<std::string> notes;   // información / pistas
  std::vector<RefFinding> findings;
  Addr scanned = 0;
  bool truncated = false;
};

struct RefReport {
  std::string scopeName;
  Addr lo = 0, hi = 0;
  std::vector<RefSection> sections;
};

Addr AddrMask(const Target& t);
bool IsExecProtect(DWORD p);

// Recorre las regiones legibles de [lo, hi) por bloques. execOnly limita a páginas ejecutables.
void ForEachChunk(const Target& t, Addr lo, Addr hi, std::size_t overlap, bool execOnly, Addr& scanned,
                  const ChunkFn& cb);
std::vector<Addr> FindPattern(const Target& t, Addr lo, Addr hi, const BytePattern& pat, std::size_t maxResults,
                              Addr& scanned, bool& truncated);
// Lee el contexto de un hallazgo. Ante fallo (total o parcial) guarda el motivo y NO aborta.
void FillContext(const Target& t, RefFinding& f, std::size_t after);

struct XrefResult {
  std::vector<RefFinding> hits;
  Addr scanned = 0;
  bool truncated = false;
};

// Quién referencia `target`: (a) puntero absoluto (datos o inmediato, cualquier alineación),
// (b) call/jmp/jcc rel32 y (c) en x64 disp32 RIP-relativo, ambos solo en páginas ejecutables.
XrefResult FindXrefs(const Target& t, Addr target, Addr lo, Addr hi, std::size_t maxResults);
// Añade a los primeros `xrefTargets` hallazgos sus referencias; el resto queda anotado.
void AttachXrefs(const Target& t, RefSection& s, const RefQuery& q, Addr lo, Addr hi, std::size_t maxResults);

RefSection QueryString(const Target& t, const RefQuery& q, bool wide, Addr lo, Addr hi, std::size_t maxResults);
RefSection QueryPattern(const Target& t, const RefQuery& q, Addr lo, Addr hi, std::size_t maxResults);
// Candidata (RVA o dirección): valida que sea legible, la describe y busca quién la referencia.
RefSection QueryCandidate(const Target& t, const RefQuery& q, const std::string& label, Addr addr, Addr lo, Addr hi,
                          std::size_t maxResults);
RefReport BuildRefReport(const Target& t, const RefQuery& q, int scope, std::size_t maxResults);
int RefReportExitCode(const RefReport& rep);

// ============================================================================
//  MÓDULO REFERENCIAS (raydamage) - parte 3: impresión
// ============================================================================

const char* RefKindStr(RefKind k);
std::string BytesHex(const std::vector<std::uint8_t>& b);
std::string BytesAscii(const std::vector<std::uint8_t>& b);
void PrintFinding(const Target& t, const RefFinding& f, const char* indent);
void PrintRefSection(const Target& t, std::size_t index, const RefSection& s);
void PrintRefReport(const Target& t, const RefQuery& q, const RefReport& rep);

// Orquesta el módulo de referencias: construye el informe (lógica) y lo imprime (presentación).
int RunRefQuery(const Target& t, const Config& c);
