#pragma once

#include "core/target.hpp"

#include <cstddef>
#include <vector>

// ============================================================================
//  MÓDULO VIEW MATRIX - parte 1: evaluador numérico puro (sin Win32)
// ============================================================================
// Modelo: la matriz típica del motor es MVP = Proyección(perspectiva) x ModelView.
// Con una proyección de perspectiva estándar, la fila 3 (w_clip) es
// -(fila z de la rotación de cámara): un vector de módulo ~1. Además, las filas
// 0, 1 y 3 (sus 3 primeras componentes) son mutuamente ortogonales porque
// provienen de las filas ortonormales de la rotación de cámara. Esa "firma" es
// muy poco probable en memoria aleatoria y permite filtrar candidatos.
// Se prueban ambos layouts: column-major (OpenGL: elemento(r,c) = m[c*4+r]) y
// row-major (elemento(r,c) = m[r*4+c]).

// BEGIN_MATRIX_EVAL

enum class MatLayout { None, ColumnMajor, RowMajor };

struct MatrixVerdict {
  bool finite = false;       // los 16 floats son finitos (std::isfinite)
  bool inRange = false;      // |v| <= kMatrixAbsMax
  bool nonTrivial = false;   // no es todo ceros / casi vacía / identidad
  bool signature = false;    // cumple la firma MVP en algún layout
  MatLayout layout = MatLayout::None;
  double lenW = 0, len0 = 0, len1 = 0;        // módulos de filas 3, 0 y 1 (3 comps)
  double cos01 = 0, cos0W = 0, cos1W = 0;     // |coseno| entre filas
  double fovYdeg = 0, aspect = 0;             // estimaciones informativas
  bool pass() const { return finite && inRange && nonTrivial && signature; }
};

MatrixVerdict EvaluateMatrix(const float* mf, double tol);

// END_MATRIX_EVAL

// ============================================================================
//  MÓDULO VIEW MATRIX - parte 2: impresión, validación y escaneo
// ============================================================================

const char* LayoutStr(MatLayout l);

// Imprime las 4 filas tal como están en memoria (m[0..3], m[4..7], ...).
void PrintMatrix(const float* m, int precision);
void PrintVerdict(const MatrixVerdict& v, double tol);

// Lee 64 bytes en `addr`, los muestra y valida. true si pasa todos los filtros.
bool ValidateMatrixAt(const Target& t, Addr addr, const char* label, int precision, double tol);

struct MatCand {
  Addr addr = 0;
  float m[16] = {};
  MatrixVerdict v;
};

// Barre el ámbito con ventanas de 64 bytes alineadas a 4 y se queda con las que pasan los filtros.
std::vector<MatCand> ScanViewMatrices(const Target& t, Addr lo, Addr hi, std::size_t maxResults,
                                      double tol, Addr& scannedOut, bool& truncated);
int RunViewMatrixScan(const Target& t, int scope, std::size_t maxResults, double tol, int diffMs, int precision);
