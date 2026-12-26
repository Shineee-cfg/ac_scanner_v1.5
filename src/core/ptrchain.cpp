#include "core/ptrchain.hpp"

#include <cstdio>

#include "core/memory.hpp"
#include "platform/format.hpp"

bool DerefChain(const Target& t, Addr start, const std::vector<std::int64_t>& offs,
                       Addr& finalAddr, bool verbose) {
  Addr cur = start;
  for (std::size_t i = 0; i < offs.size(); ++i) {
    Addr p = 0;
    ReadResult r = ReadPtr(t, cur, p);
    if (verbose) std::printf("  [%llu] *(%s) ", static_cast<unsigned long long>(i), H(t, cur).c_str());
    if (!r.ok()) {
      std::printf("-> FALLO: %s\n", WhyFailed(t, cur, r).c_str());
      return false;
    }
    if (verbose) std::printf("= %s ", H(t, p).c_str());
    if (p == 0) {
      std::printf("-> FALLO: puntero nulo (0x0); la estructura aún no existe (¿menú / sin partida?)\n");
      return false;
    }
    if (!Plausible(t, p)) {
      std::printf("-> FALLO: valor %s no es un puntero válido (fuera de rango); ¿RVA/versión incorrectos?\n", H(t, p).c_str());
      return false;
    }
    Addr next = p + static_cast<Addr>(offs[i]);
    if (t.ptrSize == 4) next &= 0xFFFFFFFFull;
    if (verbose) std::printf("%s => %s\n", Off(offs[i]).c_str(), H(t, next).c_str());
    cur = next;
  }
  finalAddr = cur;
  return true;
}
