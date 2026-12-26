#include "features/viewmatrix.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "core/memory.hpp"
#include "core/regions.hpp"
#include "platform/format.hpp"

// BEGIN_MATRIX_EVAL

static const double kMatrixAbsMax = 1e5;

static double Len3(const double* v) { return std::sqrt(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]); }
static double AbsCos3(const double* a, const double* b) {
  const double la = Len3(a), lb = Len3(b);
  if (la < 1e-9 || lb < 1e-9) return 1.0;  // degenerado: se trata como "no ortogonal"
  return std::fabs(a[0] * b[0] + a[1] * b[1] + a[2] * b[2]) / (la * lb);
}

static bool CheckSignature(const double* r0, const double* r1, const double* w, double tol, MatrixVerdict& v) {
  v.len0 = Len3(r0);
  v.len1 = Len3(r1);
  v.lenW = Len3(w);
  v.cos01 = AbsCos3(r0, r1);
  v.cos0W = AbsCos3(r0, w);
  v.cos1W = AbsCos3(r1, w);
  return std::fabs(v.lenW - 1.0) <= tol && v.len0 > 1e-3 && v.len1 > 1e-3 &&
         v.cos01 <= tol && v.cos0W <= tol && v.cos1W <= tol;
}

MatrixVerdict EvaluateMatrix(const float* mf, double tol) {
  MatrixVerdict v;
  double m[16];
  v.finite = true;
  for (int i = 0; i < 16; ++i) {
    if (!std::isfinite(mf[i])) { v.finite = false; return v; }  // salida rápida (NaN / Inf)
    m[i] = mf[i];
  }
  v.inRange = true;
  int significant = 0;
  double maxAbs = 0, maxDiffIdentity = 0;
  for (int i = 0; i < 16; ++i) {
    const double a = std::fabs(m[i]);
    maxAbs = std::max(maxAbs, a);
    if (a > 1e-6) ++significant;
    const double ident = (i % 5 == 0) ? 1.0 : 0.0;
    maxDiffIdentity = std::max(maxDiffIdentity, std::fabs(m[i] - ident));
  }
  if (maxAbs > kMatrixAbsMax) v.inRange = false;
  v.nonTrivial = significant >= 6 && maxDiffIdentity > 1e-6;
  if (!v.inRange || !v.nonTrivial) return v;

  // Column-major: fila r = (m[r], m[4+r], m[8+r]) ; w = fila 3.
  const double c0[3] = {m[0], m[4], m[8]}, c1[3] = {m[1], m[5], m[9]}, cw[3] = {m[3], m[7], m[11]};
  // Row-major: fila r = (m[4r], m[4r+1], m[4r+2]) ; w = fila 3.
  const double q0[3] = {m[0], m[1], m[2]}, q1[3] = {m[4], m[5], m[6]}, qw[3] = {m[12], m[13], m[14]};

  MatrixVerdict col = v, row = v;
  if (CheckSignature(c0, c1, cw, tol, col)) {
    v = col; v.signature = true; v.layout = MatLayout::ColumnMajor;
  } else if (CheckSignature(q0, q1, qw, tol, row)) {
    v = row; v.signature = true; v.layout = MatLayout::RowMajor;
  } else {
    v = col;  // se conservan las métricas del layout column-major para el diagnóstico
  }
  if (v.signature) {
    // P11 ~ |fila 1|, P00 ~ |fila 0|  =>  aspect = P11/P00 ; fovY = 2*atan(1/P11)
    v.aspect = v.len1 / v.len0;
    v.fovYdeg = 2.0 * std::atan(1.0 / v.len1) * 180.0 / 3.14159265358979323846;
  }
  return v;
}

// END_MATRIX_EVAL

const char* LayoutStr(MatLayout l) {
  return l == MatLayout::ColumnMajor ? "column-major (OpenGL)" : (l == MatLayout::RowMajor ? "row-major" : "desconocido");
}

// Imprime las 4 filas tal como están en memoria (m[0..3], m[4..7], ...).
void PrintMatrix(const float* m, int precision) {
  const int w = precision + 8;
  for (int r = 0; r < 4; ++r) {
    std::printf("    | %*.*f %*.*f %*.*f %*.*f |\n",
                w, precision, static_cast<double>(m[r * 4 + 0]), w, precision, static_cast<double>(m[r * 4 + 1]),
                w, precision, static_cast<double>(m[r * 4 + 2]), w, precision, static_cast<double>(m[r * 4 + 3]));
  }
}

void PrintVerdict(const MatrixVerdict& v, double tol) {
  std::printf("    [%s] 16 floats finitos (sin NaN/Inf)\n", v.finite ? "OK" : "X ");
  if (!v.finite) return;
  std::printf("    [%s] rango numérico |v| <= %.0e\n", v.inRange ? "OK" : "X ", kMatrixAbsMax);
  std::printf("    [%s] no trivial (no vacía, no identidad)\n", v.nonTrivial ? "OK" : "X ");
  if (!v.inRange || !v.nonTrivial) return;
  std::printf("    [%s] firma MVP (tol=%.3f): |w|=%.4f  cos(f0,f1)=%.4f  cos(f0,w)=%.4f  cos(f1,w)=%.4f\n",
              v.signature ? "OK" : "X ", tol, v.lenW, v.cos01, v.cos0W, v.cos1W);
  if (v.signature) {
    std::printf("    layout detectado: %s\n", LayoutStr(v.layout));
    std::printf("    estimación informativa: aspect ~ %.3f, FOV vertical ~ %.1f°\n", v.aspect, v.fovYdeg);
  } else {
    std::printf("    (si es la ModelView sin proyectar o una matriz de otro tipo, no cumplirá esta firma)\n");
  }
}

// Lee 64 bytes en `addr`, los muestra y valida. true si pasa todos los filtros.
bool ValidateMatrixAt(const Target& t, Addr addr, const char* label, int precision, double tol) {
  std::printf("  %s @ %s", label, H(t, addr).c_str());
  const std::string rel = Rel(t, addr);
  if (!rel.empty()) std::printf("  (%s)", rel.c_str());
  std::printf("\n");

  float m[16];
  ReadResult r = ReadBytes(t, addr, m, sizeof m);
  if (!r.ok()) {
    std::printf("    -> FALLO al leer 64 bytes: %s\n", WhyFailed(t, addr, r).c_str());
    return false;
  }
  PrintMatrix(m, precision);
  const MatrixVerdict v = EvaluateMatrix(m, tol);
  PrintVerdict(v, tol);
  std::printf("    veredicto: %s\n", v.pass() ? "CANDIDATA VÁLIDA" : "NO parece una view matrix");
  return v.pass();
}

// Barre el ámbito con ventanas de 64 bytes alineadas a 4 y se queda con las que pasan los filtros.
std::vector<MatCand> ScanViewMatrices(const Target& t, Addr lo, Addr hi, std::size_t maxResults,
                                             double tol, Addr& scannedOut, bool& truncated) {
  std::vector<MatCand> cands;
  std::vector<std::uint8_t> buf(kChunk);
  Addr scanned = 0;
  truncated = false;

  ForEachReadableRegion(t, lo, hi, [&](const MEMORY_BASIC_INFORMATION& mbi) {
    const Addr rb = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
    const Addr re = rb + mbi.RegionSize;
    Addr cur = (std::max(rb, lo) + 3) & ~static_cast<Addr>(3);
    const Addr end = std::min(re, hi);
    while (cur + 64 <= end) {
      std::size_t want = static_cast<std::size_t>(std::min<Addr>(kChunk, end - cur)) & ~static_cast<std::size_t>(3);
      SIZE_T got = 0;
      ReadProcessMemory(t.h, P(cur), buf.data(), want, &got);  // lectura parcial: se usan los `got` válidos
      got &= ~static_cast<SIZE_T>(3);
      scanned += got;
      for (std::size_t i = 0; i + 64 <= got; i += 4) {
        MatCand c;
        std::memcpy(c.m, &buf[i], 64);
        c.v = EvaluateMatrix(c.m, tol);
        if (!c.v.pass()) continue;
        c.addr = cur + i;
        cands.push_back(c);
        if (cands.size() >= maxResults) { truncated = true; return false; }
      }
      if (cur + want >= end) break;
      // Solape de 60 bytes (15 floats) para no perder matrices que crucen el borde del bloque.
      cur += (want > 60) ? (want - 60) : want;
    }
    return true;
  });
  scannedOut = scanned;
  return cands;
}

int RunViewMatrixScan(const Target& t, int scope, std::size_t maxResults, double tol, int diffMs, int precision) {
  const Addr lo = scope == 0 ? t.modBase : t.minAddr;
  const Addr hi = scope == 0 ? t.modBase + t.modSize : t.maxAddr + 1;
  std::printf("Ámbito: %s [%s, %s)  tolerancia=%.3f\n", scope == 0 ? "módulo principal" : "todo el espacio de usuario",
              H(t, lo).c_str(), H(t, hi).c_str(), tol);

  Addr scanned = 0;
  bool truncated = false;
  std::vector<MatCand> cands = ScanViewMatrices(t, lo, hi, maxResults, tol, scanned, truncated);
  std::printf("Candidatas: %llu%s | bytes escaneados: %llu\n", static_cast<unsigned long long>(cands.size()),
              truncated ? " (tope --max-results alcanzado)" : "", static_cast<unsigned long long>(scanned));

  for (const MatCand& c : cands) {
    const std::string rel = Rel(t, c.addr);
    std::printf("  %s  %-26s %-22s |w|=%.3f aspect=%.2f fovY=%.1f°\n", H(t, c.addr).c_str(),
                rel.empty() ? "(fuera del módulo)" : rel.c_str(), LayoutStr(c.v.layout), c.v.lenW, c.v.aspect, c.v.fovYdeg);
  }
  if (cands.empty()) {
    std::printf("  Sin candidatas. Prueba: partida en curso (no menú), --scope all, o subir --vm-tol (p. ej. 0.1).\n");
    return 1;
  }

  if (diffMs > 0) {
    std::printf("\nMueve / rota la cámara en el juego: releyendo en %d ms...\n", diffMs);
    Sleep(static_cast<DWORD>(diffMs));
    int live = 0, still = 0, lost = 0;
    for (const MatCand& c : cands) {
      float n[16];
      ReadResult r = ReadBytes(t, c.addr, n, sizeof n);
      if (!r.ok()) { ++lost; continue; }
      bool changed = false;
      for (int i = 0; i < 16; ++i) if (std::fabs(n[i] - c.m[i]) > 1e-6f) { changed = true; break; }
      if (!changed) { ++still; continue; }
      ++live;
      const MatrixVerdict v = EvaluateMatrix(n, tol);
      const std::string rel = Rel(t, c.addr);
      std::printf("\n  VIVA  %s  %s  (sigue válida: %s)\n", H(t, c.addr).c_str(), rel.c_str(), v.pass() ? "sí" : "no");
      if (live <= 5) PrintMatrix(n, precision);
    }
    std::printf("\nResumen diff: %d cambiaron (vivas), %d constantes, %d ilegibles.\n", live, still, lost);
    if (live == 0) std::printf("  Ninguna cambió: ¿la cámara estuvo quieta? Repite moviendo el ratón durante la espera.\n");
  } else {
    std::printf("\nSugerencia: repite con --vm-diff 5000 y mueve la cámara para distinguir la matriz viva de copias estáticas.\n");
  }
  return 0;
}
