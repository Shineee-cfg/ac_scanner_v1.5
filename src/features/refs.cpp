#include "features/refs.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "core/memory.hpp"
#include "core/regions.hpp"
#include "features/inspect.hpp"
#include "platform/format.hpp"

// BEGIN_REF_PURE

int HexVal(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

// Acepta "8B 45 ?? 50", "8B45??50" y "8B ? 50" ('?' o '??' = comodín de un byte).
bool ParseHexPattern(const std::string& text, BytePattern& out, std::string& err) {
  out = BytePattern();
  std::string s;
  for (char ch : text) {
    if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n') s.push_back(ch);
  }
  bool anyFixed = false;
  for (std::size_t i = 0; i < s.size();) {
    if (s[i] == '?') {
      ++i;
      if (i < s.size() && s[i] == '?') ++i;
      out.bytes.push_back(0);
      out.mask.push_back(0x00);
      continue;
    }
    const int hi = HexVal(s[i]);
    const int lo = (i + 1 < s.size()) ? HexVal(s[i + 1]) : -1;
    if (hi < 0 || lo < 0) {
      err = "token inválido cerca del carácter " + std::to_string(i + 1) + " (se esperaba 'XX' o '?" "?')";
      return false;
    }
    out.bytes.push_back(static_cast<std::uint8_t>(hi * 16 + lo));
    out.mask.push_back(0xFF);
    anyFixed = true;
    i += 2;
  }
  if (out.empty()) { err = "patrón vacío"; return false; }
  if (out.size() > kMaxPatternLen) { err = "patrón demasiado largo (máx. " + std::to_string(kMaxPatternLen) + " bytes)"; return false; }
  if (!anyFixed) { err = "el patrón solo tiene comodines"; return false; }
  return true;
}

// Cadena -> patrón exacto. wide=true genera UTF-16LE (solo ASCII).
bool PatternFromString(const std::string& s, bool wide, BytePattern& out, std::string& err) {
  out = BytePattern();
  if (s.empty()) { err = "cadena vacía"; return false; }
  for (unsigned char ch : s) {
    if (wide && ch >= 0x80) { err = "la búsqueda UTF-16 (--rd-wide) solo admite caracteres ASCII"; return false; }
    out.bytes.push_back(ch);
    out.mask.push_back(0xFF);
    if (wide) { out.bytes.push_back(0); out.mask.push_back(0xFF); }
  }
  if (out.size() > kMaxPatternLen) { err = "cadena demasiado larga"; return false; }
  return true;
}

// Valor de puntero little-endian de `ptrSize` bytes (4 u 8) como patrón exacto.
BytePattern PatternFromAddr(std::uint64_t v, std::size_t ptrSize) {
  BytePattern p;
  for (std::size_t i = 0; i < ptrSize; ++i) {
    p.bytes.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xFF));
    p.mask.push_back(0xFF);
  }
  return p;
}

bool MatchAt(const std::uint8_t* p, const BytePattern& pat) {
  for (std::size_t i = 0; i < pat.bytes.size(); ++i) {
    if ((p[i] ^ pat.bytes[i]) & pat.mask[i]) return false;
  }
  return true;
}

bool WalkChunks(std::uint64_t cur, std::uint64_t end, std::size_t chunk, std::size_t overlap, std::size_t page,
                       std::vector<std::uint8_t>& buf, const ReadFn& rd, std::uint64_t& scanned, const ChunkFn& cb) {
  if (buf.size() < chunk) buf.resize(chunk);
  while (cur < end) {
    const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(chunk, end - cur));
    const std::size_t got = std::min(rd(cur, buf.data(), want), want);
    const bool last = (cur + want >= end);
    std::size_t posLimit = got;
    std::size_t advance = want;
    if (got < want) {  // lectura parcial/fallida: se evalúa lo leído y se salta la zona ilegible por páginas
      advance = got > 0 ? got : std::min<std::uint64_t>(want, page - (cur % page));
    } else if (!last && want > overlap) {  // bloque completo y quedan más: se solapa
      posLimit = got - overlap;
      advance = want - overlap;
    }
    scanned += std::min(got, advance);
    if (got > 0 && !cb(cur, buf.data(), got, posLimit)) return false;
    cur += advance;
  }
  return true;
}

// ---- Búsqueda de patrón dentro de un buffer --------------------------------
bool ScanBufPattern(const std::uint8_t* buf, std::size_t got, std::size_t posLimit, const BytePattern& pat,
                           std::uint64_t base, const std::function<bool(std::uint64_t)>& onHit) {
  const std::size_t n = pat.size();
  if (n == 0 || got < n) return true;
  const std::size_t lim = std::min(posLimit, got - n + 1);  // solo posiciones donde cabe el patrón
  for (std::size_t i = 0; i < lim; ++i) {
    if (MatchAt(buf + i, pat) && !onHit(base + i)) return false;
  }
  return true;
}

// E8 rel32 (call), E9 rel32 (jmp), 0F 80..8F rel32 (jcc). destino = inicio + longitud + rel32.
bool ScanBufRel(const std::uint8_t* buf, std::size_t got, std::size_t posLimit, std::uint64_t base,
                       std::uint64_t target, std::uint64_t addrMask, const std::function<bool(const BranchHit&)>& onHit) {
  const std::size_t lim = std::min(posLimit, got);
  for (std::size_t i = 0; i < lim; ++i) {
    BranchKind kind = BranchKind::Call;
    unsigned len = 0;
    std::size_t immOff = 0;
    if ((buf[i] == 0xE8 || buf[i] == 0xE9) && i + 5 <= got) {
      kind = (buf[i] == 0xE8) ? BranchKind::Call : BranchKind::Jmp;
      len = 5;
      immOff = 1;
    } else if (buf[i] == 0x0F && i + 6 <= got && buf[i + 1] >= 0x80 && buf[i + 1] <= 0x8F) {
      kind = BranchKind::Jcc;
      len = 6;
      immOff = 2;
    } else {
      continue;
    }
    std::int32_t rel = 0;
    std::memcpy(&rel, buf + i + immOff, 4);
    const std::uint64_t dest = (base + i + len + static_cast<std::uint64_t>(static_cast<std::int64_t>(rel))) & addrMask;
    if (dest == target) {
      BranchHit h;
      h.at = base + i;
      h.kind = kind;
      h.len = len;
      if (!onHit(h)) return false;
    }
  }
  return true;
}

// x64: disp32 RIP-relativo. destino = (dirección tras el disp32) + disp32. Heurística: asume que el
// disp32 es el último campo de la instrucción (lea/mov sin inmediato). Reporta la dirección del disp32.
bool ScanBufRipRel(const std::uint8_t* buf, std::size_t got, std::size_t posLimit, std::uint64_t base,
                          std::uint64_t target, const std::function<bool(std::uint64_t)>& onHit) {
  if (got < 4) return true;
  const std::size_t lim = std::min(posLimit, got - 3);
  for (std::size_t i = 0; i < lim; ++i) {
    std::int32_t disp = 0;
    std::memcpy(&disp, buf + i, 4);
    const std::uint64_t dest = base + i + 4 + static_cast<std::uint64_t>(static_cast<std::int64_t>(disp));
    if (dest == target && !onHit(base + i)) return false;
  }
  return true;
}

// ---- Pista informativa: ¿los primeros bytes parecen el inicio de una función? ----
const char* PrologueHint(const std::uint8_t* b, std::size_t n, std::size_t ptrSize) {
  struct Sig { std::uint8_t bytes[5]; std::size_t len; const char* text; std::size_t bits; };
  static const Sig sigs[] = {
      {{0x8B, 0xFF, 0x55, 0x8B, 0xEC}, 5, "mov edi,edi; push ebp; mov ebp,esp (hot-patch)", 4},
      {{0x55, 0x8B, 0xEC, 0, 0}, 3, "push ebp; mov ebp,esp", 4},
      {{0x55, 0x89, 0xE5, 0, 0}, 3, "push ebp; mov ebp,esp (AT&T)", 4},
      {{0x83, 0xEC, 0, 0, 0}, 2, "sub esp,imm8", 4},
      {{0x81, 0xEC, 0, 0, 0}, 2, "sub esp,imm32", 4},
      {{0x48, 0x83, 0xEC, 0, 0}, 3, "sub rsp,imm8", 8},
      {{0x48, 0x81, 0xEC, 0, 0}, 3, "sub rsp,imm32", 8},
      {{0x40, 0x53, 0, 0, 0}, 2, "push rbx", 8},
      {{0x55, 0x48, 0x8B, 0xEC, 0}, 4, "push rbp; mov rbp,rsp", 8},
      {{0x48, 0x89, 0x5C, 0x24, 0}, 4, "mov [rsp+x],rbx", 8},
  };
  for (const Sig& s : sigs) {
    if (s.bits == ptrSize && n >= s.len && std::memcmp(b, s.bytes, s.len) == 0) return s.text;
  }
  return nullptr;
}

// END_REF_PURE

Addr AddrMask(const Target& t) { return t.ptrSize == 4 ? 0xFFFFFFFFull : ~static_cast<Addr>(0); }

bool IsExecProtect(DWORD p) {
  if (p & (PAGE_GUARD | PAGE_NOACCESS)) return false;
  return (p & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

// Recorre las regiones legibles de [lo, hi) por bloques. execOnly limita a páginas ejecutables.
void ForEachChunk(const Target& t, Addr lo, Addr hi, std::size_t overlap, bool execOnly, Addr& scanned,
                         const ChunkFn& cb) {
  std::vector<std::uint8_t> buf(kChunk);
  const ReadFn rd = [&](std::uint64_t a, void* out, std::size_t n) -> std::size_t {
    SIZE_T got = 0;
    ReadProcessMemory(t.h, P(a), out, n, &got);  // parcial tolerado: se usan los `got` bytes válidos
    return static_cast<std::size_t>(got);
  };
  ForEachReadableRegion(t, lo, hi, [&](const MEMORY_BASIC_INFORMATION& mbi) {
    if (execOnly && !IsExecProtect(mbi.Protect)) return true;
    const Addr rb = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
    const Addr cur = std::max(rb, lo);
    const Addr end = std::min<Addr>(rb + mbi.RegionSize, hi);
    return WalkChunks(cur, end, kChunk, overlap, kPageSize, buf, rd, scanned, cb);
  });
}

std::vector<Addr> FindPattern(const Target& t, Addr lo, Addr hi, const BytePattern& pat, std::size_t maxResults,
                                     Addr& scanned, bool& truncated) {
  std::vector<Addr> hits;
  truncated = false;
  if (pat.empty() || maxResults == 0) return hits;
  ForEachChunk(t, lo, hi, pat.size() - 1, false, scanned,
               [&](std::uint64_t base, const std::uint8_t* buf, std::size_t got, std::size_t posLimit) {
                 return ScanBufPattern(buf, got, posLimit, pat, base, [&](std::uint64_t a) {
                   hits.push_back(a);
                   if (hits.size() >= maxResults) { truncated = true; return false; }
                   return true;
                 });
               });
  return hits;
}

// Lee el contexto de un hallazgo. Ante fallo (total o parcial) guarda el motivo y NO aborta.
void FillContext(const Target& t, RefFinding& f, std::size_t after) {
  if (after == 0) return;
  Addr start = f.addr;
  if ((f.kind == RefKind::AbsPointer || f.kind == RefKind::RipRel) && f.addr >= kCtxBeforeRef &&
      Plausible(t, f.addr - kCtxBeforeRef)) {
    start = f.addr - kCtxBeforeRef;
  }
  const std::size_t n = static_cast<std::size_t>(f.addr - start) + after;
  f.ctxAddr = start;
  f.bytes.assign(n, 0);
  const ReadResult r = ReadBytes(t, start, f.bytes.data(), n);
  if (!r.ok()) {
    f.ctxError = WhyFailed(t, start, r);
    f.bytes.resize(std::min<std::size_t>(r.got, n));
  }
}

// Quién referencia `target`: (a) puntero absoluto (datos o inmediato, cualquier alineación),
// (b) call/jmp/jcc rel32 y (c) en x64 disp32 RIP-relativo, ambos solo en páginas ejecutables.
XrefResult FindXrefs(const Target& t, Addr target, Addr lo, Addr hi, std::size_t maxResults) {
  XrefResult xr;
  if (maxResults == 0) return xr;

  bool trunc = false;
  const BytePattern ptrPat = PatternFromAddr(target, t.ptrSize);
  for (Addr a : FindPattern(t, lo, hi, ptrPat, maxResults, xr.scanned, trunc)) {
    RefFinding f;
    f.kind = RefKind::AbsPointer;
    f.addr = a;
    f.target = target;
    xr.hits.push_back(f);
  }
  xr.truncated = trunc;

  const Addr mask = AddrMask(t);
  const bool rip = (t.ptrSize == 8);
  ForEachChunk(t, lo, hi, kBranchOverlap, true, xr.scanned,
               [&](std::uint64_t base, const std::uint8_t* buf, std::size_t got, std::size_t posLimit) {
                 bool cont = ScanBufRel(buf, got, posLimit, base, target, mask, [&](const BranchHit& h) {
                   RefFinding f;
                   f.kind = h.kind == BranchKind::Call ? RefKind::CallRel
                                                        : (h.kind == BranchKind::Jmp ? RefKind::JmpRel : RefKind::JccRel);
                   f.addr = h.at;
                   f.target = target;
                   // Comprobar ANTES de insertar: la pasada de punteros absolutos puede haber llenado
                   // ya el cupo, y comprobar solo después dejaba maxResults + 1 entradas.
                   if (xr.hits.size() >= maxResults) { xr.truncated = true; return false; }
                   xr.hits.push_back(f);
                   // Cortar también al llenar el cupo conserva el aviso "(tope alcanzado)" de siempre.
                   if (xr.hits.size() >= maxResults) { xr.truncated = true; return false; }
                   return true;
                 });
                 if (cont && rip) {
                   cont = ScanBufRipRel(buf, got, posLimit, base, target, [&](std::uint64_t a) {
                     RefFinding f;
                     f.kind = RefKind::RipRel;
                     f.addr = a;
                     f.target = target;
                     // Comprobar ANTES de insertar: la pasada de punteros absolutos puede haber llenado
                     // ya el cupo, y comprobar solo después dejaba maxResults + 1 entradas.
                     if (xr.hits.size() >= maxResults) { xr.truncated = true; return false; }
                     xr.hits.push_back(f);
                     // Cortar también al llenar el cupo conserva el aviso "(tope alcanzado)" de siempre.
                     if (xr.hits.size() >= maxResults) { xr.truncated = true; return false; }
                     return true;
                   });
                 }
                 return cont;
               });

  std::sort(xr.hits.begin(), xr.hits.end(), [](const RefFinding& a, const RefFinding& b) { return a.addr < b.addr; });
  return xr;
}

// Añade a los primeros `xrefTargets` hallazgos sus referencias; el resto queda anotado.
void AttachXrefs(const Target& t, RefSection& s, const RefQuery& q, Addr lo, Addr hi, std::size_t maxResults) {
  std::size_t done = 0;
  for (RefFinding& f : s.findings) {
    if (!q.followRefs) { f.xrefNote = "desactivado (--rd-no-xref)"; continue; }
    if (done >= q.xrefTargets) { f.xrefNote = "omitido (límite --rd-xref-limit)"; continue; }
    ++done;
    XrefResult xr = FindXrefs(t, f.addr, lo, hi, maxResults);
    f.xrefsSearched = true;
    f.xrefsTruncated = xr.truncated;
    f.xrefs = std::move(xr.hits);
    for (RefFinding& x : f.xrefs) FillContext(t, x, q.ctxBytes);
  }
}

RefSection QueryString(const Target& t, const RefQuery& q, bool wide, Addr lo, Addr hi, std::size_t maxResults) {
  RefSection s;
  s.title = "Cadena \"" + q.text + "\" (" + (wide ? "UTF-16LE" : "ASCII/UTF-8") + ")";
  BytePattern pat;
  std::string err;
  if (!PatternFromString(q.text, wide, pat, err)) {
    s.status = SectionStatus::Failed;
    s.reason = err;
    return s;
  }
  for (Addr a : FindPattern(t, lo, hi, pat, maxResults, s.scanned, s.truncated)) {
    RefFinding f;
    f.kind = wide ? RefKind::StringWide : RefKind::StringAscii;
    f.addr = a;
    FillContext(t, f, q.ctxBytes);
    s.findings.push_back(f);
  }
  if (s.findings.empty()) {
    s.status = SectionStatus::NotFound;
    s.notes.push_back("Los nombres de funciones C++ normalmente NO se guardan como cadena en un build release; "
                      "si no aparece, usa --rd-rva (RVA obtenida con un desensamblador) o --rd-pattern.");
    return s;
  }
  s.status = SectionStatus::Found;
  AttachXrefs(t, s, q, lo, hi, maxResults);
  return s;
}

RefSection QueryPattern(const Target& t, const RefQuery& q, Addr lo, Addr hi, std::size_t maxResults) {
  RefSection s;
  s.title = "Patrón \"" + q.patternText + "\" (" + std::to_string(q.pattern.size()) + " bytes)";
  for (Addr a : FindPattern(t, lo, hi, q.pattern, maxResults, s.scanned, s.truncated)) {
    RefFinding f;
    f.kind = RefKind::Pattern;
    f.addr = a;
    FillContext(t, f, std::max<std::size_t>(q.ctxBytes, q.pattern.size()));
    s.findings.push_back(f);
  }
  if (s.findings.empty()) {
    s.status = SectionStatus::NotFound;
    s.notes.push_back("Sin coincidencias: revisa comodines ('?" "?') en bytes que dependan de la versión/compilación.");
    return s;
  }
  s.status = SectionStatus::Found;
  if (s.findings.size() > 1) s.notes.push_back("Varias coincidencias: un patrón de firma útil debería ser único.");
  AttachXrefs(t, s, q, lo, hi, maxResults);
  return s;
}

// Candidata (RVA o dirección): valida que sea legible, la describe y busca quién la referencia.
RefSection QueryCandidate(const Target& t, const RefQuery& q, const std::string& label, Addr addr, Addr lo, Addr hi,
                                 std::size_t maxResults) {
  RefSection s;
  const std::string rel = Rel(t, addr);
  s.title = "Candidata " + label + " @ " + H(t, addr) + (rel.empty() ? "" : " (" + rel + ")");

  std::uint8_t probe[16] = {};
  const ReadResult r = ReadBytes(t, addr, probe, sizeof probe);
  if (!r.ok()) {
    s.status = SectionStatus::Failed;
    s.reason = "no se pudieron leer 16 bytes: " + WhyFailed(t, addr, r);
    return s;
  }

  s.notes.push_back(DescribeRegionAt(t, addr));
  MEMORY_BASIC_INFORMATION mbi{};
  const bool exec = VirtualQueryEx(t.h, P(addr), &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_COMMIT &&
                    IsExecProtect(mbi.Protect);
  s.notes.push_back(std::string("dentro del módulo principal: ") + (InModule(t, addr) ? "sí" : "no") +
                    " | región ejecutable: " + (exec ? "sí" : "no"));
  if (const char* hint = PrologueHint(probe, sizeof probe, t.ptrSize)) {
    s.notes.push_back(std::string("pista: los primeros bytes parecen un prólogo de función (") + hint + ")");
  } else if (exec) {
    s.notes.push_back("pista: los primeros bytes no coinciden con un prólogo típico (puede ser un inlining/otro compilador)");
  }

  RefFinding f;
  f.kind = RefKind::Candidate;
  f.addr = addr;
  FillContext(t, f, std::max<std::size_t>(q.ctxBytes, 1));
  s.findings.push_back(f);
  s.status = SectionStatus::Found;
  AttachXrefs(t, s, q, lo, hi, maxResults);
  return s;
}

RefReport BuildRefReport(const Target& t, const RefQuery& q, int scope, std::size_t maxResults) {
  RefReport rep;
  rep.scopeName = scope == 0 ? "módulo principal" : "todo el espacio de usuario";
  rep.lo = scope == 0 ? t.modBase : t.minAddr;
  rep.hi = scope == 0 ? t.modBase + t.modSize : t.maxAddr + 1;

  if (!q.text.empty()) {
    rep.sections.push_back(QueryString(t, q, false, rep.lo, rep.hi, maxResults));
    if (q.wide) rep.sections.push_back(QueryString(t, q, true, rep.lo, rep.hi, maxResults));
  }
  if (!q.pattern.empty()) rep.sections.push_back(QueryPattern(t, q, rep.lo, rep.hi, maxResults));
  for (std::int64_t rva : q.rvas) {
    rep.sections.push_back(QueryCandidate(t, q, "RVA " + Off(rva), t.modBase + static_cast<Addr>(rva), rep.lo, rep.hi, maxResults));
  }
  for (Addr a : q.addrs) {
    rep.sections.push_back(QueryCandidate(t, q, "dirección", a, rep.lo, rep.hi, maxResults));
  }
  return rep;
}

int RefReportExitCode(const RefReport& rep) {
  for (const RefSection& s : rep.sections) {
    if (s.status == SectionStatus::Failed) return 1;
  }
  return 0;  // "no encontrado" no es un fallo: la consulta se ejecutó correctamente
}

// ============================================================================
//  MÓDULO REFERENCIAS (raydamage) - parte 3: impresión
// ============================================================================

const char* RefKindStr(RefKind k) {
  switch (k) {
    case RefKind::StringAscii: return "CADENA(A)";
    case RefKind::StringWide:  return "CADENA(W)";
    case RefKind::Pattern:     return "PATRON";
    case RefKind::Candidate:   return "CANDIDATA";
    case RefKind::AbsPointer:  return "PTR-ABS";
    case RefKind::CallRel:     return "CALL rel32";
    case RefKind::JmpRel:      return "JMP rel32";
    case RefKind::JccRel:      return "Jcc rel32";
    case RefKind::RipRel:      return "RIP-REL (aprox.)";
  }
  return "?";
}

std::string BytesHex(const std::vector<std::uint8_t>& b) {
  std::string s;
  char tmp[4];
  for (std::size_t i = 0; i < b.size(); ++i) {
    std::snprintf(tmp, sizeof tmp, "%02X", b[i]);
    if (i) s += ' ';
    s += tmp;
  }
  return s;
}

std::string BytesAscii(const std::vector<std::uint8_t>& b) {
  std::string s;
  for (std::uint8_t c : b) s += (c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '.';
  return s;
}

void PrintFinding(const Target& t, const RefFinding& f, const char* indent) {
  const std::string rel = Rel(t, f.addr);
  std::printf("%s%-16s %s%s%s", indent, RefKindStr(f.kind), H(t, f.addr).c_str(), rel.empty() ? "" : "  ", rel.c_str());
  if (f.target) std::printf("  -> %s", H(t, f.target).c_str());
  std::printf("\n");
  if (!f.bytes.empty()) {
    std::printf("%s  bytes @%s: %s  |%s|\n", indent, H(t, f.ctxAddr).c_str(), BytesHex(f.bytes).c_str(), BytesAscii(f.bytes).c_str());
  }
  if (!f.ctxError.empty()) std::printf("%s  [!] contexto: %s\n", indent, f.ctxError.c_str());
}

void PrintRefSection(const Target& t, std::size_t index, const RefSection& s) {
  std::printf("\n[%llu] %s\n", static_cast<unsigned long long>(index + 1), s.title.c_str());
  if (s.status == SectionStatus::Failed) {
    std::printf("    FALLO: %s\n", s.reason.c_str());
    return;
  }
  for (const std::string& n : s.notes) std::printf("    %s\n", n.c_str());
  if (s.status == SectionStatus::NotFound) {
    std::printf("    Sin hallazgos (%llu bytes escaneados).\n", static_cast<unsigned long long>(s.scanned));
    return;
  }
  std::printf("    Hallazgos: %llu%s | bytes escaneados: %llu\n", static_cast<unsigned long long>(s.findings.size()),
              s.truncated ? " (tope --max-results alcanzado)" : "", static_cast<unsigned long long>(s.scanned));
  for (const RefFinding& f : s.findings) {
    PrintFinding(t, f, "    ");
    if (f.xrefsSearched) {
      std::printf("      Referencias a %s: %llu%s\n", H(t, f.addr).c_str(), static_cast<unsigned long long>(f.xrefs.size()),
                  f.xrefsTruncated ? " (tope alcanzado)" : "");
      for (const RefFinding& x : f.xrefs) PrintFinding(t, x, "        ");
    } else if (!f.xrefNote.empty()) {
      std::printf("      Referencias: %s\n", f.xrefNote.c_str());
    }
  }
}

void PrintRefReport(const Target& t, const RefQuery& q, const RefReport& rep) {
  std::printf("Ámbito: %s [%s, %s) | contexto=%llu bytes | xrefs: %s\n", rep.scopeName.c_str(), H(t, rep.lo).c_str(),
              H(t, rep.hi).c_str(), static_cast<unsigned long long>(q.ctxBytes),
              q.followRefs ? "sí" : "no");
  if (rep.sections.empty()) {
    std::printf("  No hay consultas definidas.\n");
    return;
  }
  for (std::size_t i = 0; i < rep.sections.size(); ++i) PrintRefSection(t, i, rep.sections[i]);

  std::size_t found = 0, notFound = 0, failed = 0, xrefTotal = 0;
  std::printf("\n--- Resumen ---\n");
  for (const RefSection& s : rep.sections) {
    std::size_t xr = 0;
    for (const RefFinding& f : s.findings) xr += f.xrefs.size();
    xrefTotal += xr;
    switch (s.status) {
      case SectionStatus::Found:
        ++found;
        std::printf("  [OK] %s: %llu hallazgo(s), %llu referencia(s)\n", s.title.c_str(),
                    static_cast<unsigned long long>(s.findings.size()), static_cast<unsigned long long>(xr));
        break;
      case SectionStatus::NotFound:
        ++notFound;
        std::printf("  [--] %s: sin hallazgos\n", s.title.c_str());
        break;
      case SectionStatus::Failed:
        ++failed;
        std::printf("  [X ] %s: FALLO: %s\n", s.title.c_str(), s.reason.c_str());
        break;
    }
  }
  std::printf("Consultas: %llu con hallazgos, %llu sin hallazgos, %llu con fallo | referencias totales: %llu\n",
              static_cast<unsigned long long>(found), static_cast<unsigned long long>(notFound),
              static_cast<unsigned long long>(failed), static_cast<unsigned long long>(xrefTotal));
}

// Orquesta el módulo de referencias: construye el informe (lógica) y lo imprime (presentación).
int RunRefQuery(const Target& t, const Config& c) {
  Section("referencias raydamage (solo lectura)");
  const int scope = c.scope >= 0 ? c.scope : 0;  // auto = módulo principal
  const RefReport rep = BuildRefReport(t, c.rd, scope, c.maxResults);
  PrintRefReport(t, c.rd, rep);
  return RefReportExitCode(rep);
}
