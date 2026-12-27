#include "features/monitor.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>

#include "core/memory.hpp"
#include "core/ptrchain.hpp"
#include "features/config.hpp"
#include "platform/format.hpp"

#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002  // Windows 10 1803+
#endif

namespace {

// Último valor leído; solo se usa el campo que corresponde al tipo.
struct Sample {
  std::int64_t i = 0;  // i32 / u8
  float f = 0;         // f32
  Addr p = 0;          // ptr
};

// Ctrl+C solo marca la bandera: el bucle termina e imprime el resumen.
volatile LONG g_stopRequested = 0;

BOOL WINAPI OnCtrlC(DWORD event) {
  if (event != CTRL_C_EVENT) return FALSE;
  InterlockedExchange(&g_stopRequested, 1);
  return TRUE;
}

// Reloj monotónico en milisegundos. GetTickCount64 solo avanza cada ~15 ms.
double NowMs() {
  LARGE_INTEGER freq{}, count{};
  QueryPerformanceFrequency(&freq);
  QueryPerformanceCounter(&count);
  return static_cast<double>(count.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
}

// Espera precisa con un temporizador de alta resolución; si el sistema no lo ofrece, Sleep.
class Waiter {
 public:
  Waiter()
      : timer_(CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS)) {}

  void Wait(double ms) {
    if (timer_.valid()) {
      LARGE_INTEGER due{};
      due.QuadPart = -static_cast<LONGLONG>(ms * 10000.0);  // relativo, en unidades de 100 ns
      if (SetWaitableTimer(timer_.get(), &due, 0, nullptr, nullptr, FALSE)) {
        WaitForSingleObject(timer_.get(), INFINITE);
        return;
      }
    }
    Sleep(static_cast<DWORD>(std::ceil(ms)));
  }

  // Espera hasta `deadline` en tramos cortos, para que Ctrl+C no tenga que aguardar un intervalo
  // largo completo. Devuelve false si se pidió detener.
  bool Until(double deadline) {
    for (;;) {
      if (g_stopRequested) return false;
      const double left = deadline - NowMs();
      if (left <= 0) return true;
      Wait(std::min(left, 100.0));
    }
  }

 private:
  ScopedHandle timer_;
};

const char* TypeName(MonitorType type) {
  switch (type) {
    case MonitorType::F32: return "f32";
    case MonitorType::U8:  return "u8";
    case MonitorType::Ptr: return "ptr";
    default:               return "i32";
  }
}

ReadResult ReadSample(const Target& t, Addr addr, MonitorType type, Sample& out) {
  switch (type) {
    case MonitorType::F32: return ReadValue(t, addr, out.f);
    case MonitorType::Ptr: return ReadPtr(t, addr, out.p);
    case MonitorType::U8: {
      std::uint8_t v = 0;
      const ReadResult r = ReadValue(t, addr, v);
      out.i = v;
      return r;
    }
    default: {
      std::int32_t v = 0;
      const ReadResult r = ReadValue(t, addr, v);
      out.i = v;
      return r;
    }
  }
}

bool Changed(const Sample& a, const Sample& b, MonitorType type) {
  switch (type) {
    case MonitorType::F32:
      // Con NaN la resta nunca supera el umbral: el paso a/desde NaN se trata aparte.
      if (std::isnan(a.f) || std::isnan(b.f)) return std::isnan(a.f) != std::isnan(b.f);
      return std::fabs(b.f - a.f) > 1e-6f;
    case MonitorType::Ptr: return a.p != b.p;
    default:               return a.i != b.i;
  }
}

std::string ValueText(const Target& t, const Sample& s, MonitorType type, int precision) {
  char b[64];
  switch (type) {
    case MonitorType::F32: std::snprintf(b, sizeof b, "%.*f", precision, static_cast<double>(s.f)); break;
    case MonitorType::Ptr: return H(t, s.p);
    default:               std::snprintf(b, sizeof b, "%lld", static_cast<long long>(s.i)); break;
  }
  return b;
}

std::string DeltaText(const Sample& a, const Sample& b, MonitorType type, int precision) {
  char s[64];
  switch (type) {
    case MonitorType::F32:
      std::snprintf(s, sizeof s, "%+.*f", precision, static_cast<double>(b.f) - static_cast<double>(a.f));
      break;
    case MonitorType::Ptr: return Off(static_cast<std::int64_t>(b.p - a.p));
    default:               std::snprintf(s, sizeof s, "%+lld", static_cast<long long>(b.i - a.i)); break;
  }
  return s;
}

// Qué se vigila. En modo ammo, `lpSlot` es donde está el puntero a localplayer: se relee en cada
// vuelta para no seguir leyendo un objeto antiguo si cambia.
struct Watch {
  Addr addr = 0;
  MonitorType type = MonitorType::I32;
  Addr lpSlot = 0;  // 0 = modo genérico
  Addr lp = 0;
  Addr off = 0;
};

struct Tally {
  std::size_t changes = 0;
  std::size_t reads = 0;
  std::int64_t shots = 0;    // balas descontadas
  std::size_t reloads = 0;   // veces que la munición subió
};

void PrintAmmoBaseline(std::int64_t ammo) {
  std::printf("ammo = %lld%s\n", static_cast<long long>(ammo),
              (ammo < 0 || ammo > 1000) ? "   [!] valor atípico: ¿offset/versión incorrectos?" : "");
}

// Bucle común a ambos modos: lee, compara e imprime cada cambio hasta que se cumple una
// condición de parada. Devuelve el motivo.
const char* Poll(const Target& t, Watch w, const MonitorCfg& m, int precision, double start, Tally& tally) {
  const bool ammo = w.lpSlot != 0;
  const double limit = start + m.timeoutMs;  // sin efecto si timeoutMs == 0
  Waiter waiter;

  Sample prev;
  ReadResult r = ReadSample(t, w.addr, w.type, prev);
  if (!r.ok()) {
    std::printf("[!] read failed: %s\n", WhyFailed(t, w.addr, r).c_str());
    return "read_failed";
  }
  ++tally.reads;
  if (ammo) PrintAmmoBaseline(prev.i);
  else std::printf("initial = %s\n", ValueText(t, prev, w.type, precision).c_str());

  for (;;) {
    std::fflush(stdout);  // ver las líneas al momento aunque la salida esté redirigida
    const double now = NowMs();
    if (m.timeoutMs > 0 && now >= limit) return "timeout";
    double next = now + static_cast<double>(m.intervalMs);
    if (m.timeoutMs > 0) next = std::min(next, limit);  // el último intervalo no excede el timeout
    if (!waiter.Until(next)) return "Ctrl+C";

    bool rebase = false;
    if (ammo) {
      Addr lp = 0;
      r = ReadPtr(t, w.lpSlot, lp);
      if (!r.ok()) {
        std::printf("[!] read failed: %s\n", WhyFailed(t, w.lpSlot, r).c_str());
        return "read_failed";
      }
      if (lp != w.lp) {
        if (lp == 0 || !Plausible(t, lp)) {
          std::printf("[!] read failed: localplayer ya no es un puntero válido (%s)\n", H(t, lp).c_str());
          return "read_failed";
        }
        std::printf("[%6.3fs] [!] localplayer cambió: %s -> %s; se toma una nueva referencia\n",
                    (NowMs() - start) / 1000.0, H(t, w.lp).c_str(), H(t, lp).c_str());
        w.lp = lp;
        w.addr = lp + w.off;
        rebase = true;
      }
    }

    Sample cur;
    r = ReadSample(t, w.addr, w.type, cur);
    if (!r.ok()) {
      std::printf("[!] read failed: %s\n", WhyFailed(t, w.addr, r).c_str());
      return "read_failed";
    }
    ++tally.reads;
    if (rebase) {  // la diferencia entre dos objetos distintos no es un disparo
      prev = cur;
      PrintAmmoBaseline(cur.i);
      continue;
    }
    if (!Changed(prev, cur, w.type)) continue;

    const double secs = (NowMs() - start) / 1000.0;
    const std::string before = ValueText(t, prev, w.type, precision);
    const std::string after = ValueText(t, cur, w.type, precision);
    const std::string delta = DeltaText(prev, cur, w.type, precision);
    if (ammo) {
      // Heurística: si la munición baja se asume disparo; si sube, recarga (recoger munición
      // también la sube). Varios disparos dentro de un intervalo salen como un delta mayor que 1.
      if (cur.i < prev.i) tally.shots += prev.i - cur.i;
      else ++tally.reloads;
      std::printf("[%6.3fs] %s: ammo %s -> %s (delta %s)\n", secs, cur.i < prev.i ? "SHOT" : "RELOAD?",
                  before.c_str(), after.c_str(), delta.c_str());
    } else {
      std::printf("[%6.3fs] %s -> %s (delta %s)\n", secs, before.c_str(), after.c_str(), delta.c_str());
    }
    prev = cur;
    ++tally.changes;
    if (m.maxChanges > 0 && tally.changes >= m.maxChanges) return "maxChanges";
  }
}

}  // namespace

int RunMonitor(const Target& t, const Config& c) {
  const MonitorCfg& m = c.monitor;
  Watch w;

  if (m.isAmmo) {
    Section("monitor de munición");
    w.lpSlot = t.modBase + static_cast<Addr>(c.localPlayerRva);
    if (!DerefChain(t, w.lpSlot, {0}, w.lp)) return 1;
    w.off = static_cast<Addr>(c.offAmmo);
    w.addr = w.lp + w.off;
    std::printf("[monitor-ammo] localplayer=%s offAmmo=%s interval=%llums\n", H(t, w.lp).c_str(),
                Off(c.offAmmo).c_str(), static_cast<unsigned long long>(m.intervalMs));
  } else {
    Section("monitor");
    w.addr = m.isRva ? t.modBase + m.addr : m.addr;
    w.type = m.type;
    std::printf("[monitor] addr=%s type=%s interval=%llums maxChanges=%llu timeout=%dms\n", H(t, w.addr).c_str(),
                TypeName(m.type), static_cast<unsigned long long>(m.intervalMs),
                static_cast<unsigned long long>(m.maxChanges), m.timeoutMs);
  }
  if (m.timeoutMs == 0) std::printf("[+] Sin límite de tiempo: Ctrl+C para terminar.\n");

  g_stopRequested = 0;
  SetConsoleCtrlHandler(OnCtrlC, TRUE);
  Tally tally;
  const double start = NowMs();
  const std::string reason = Poll(t, w, m, c.precision, start, tally);
  const double secs = (NowMs() - start) / 1000.0;
  SetConsoleCtrlHandler(OnCtrlC, FALSE);

  std::printf("[monitor] fin: %llu cambios en %.3f segundos (maxChanges=%llu, timeout=%dms)\n",
              static_cast<unsigned long long>(tally.changes), secs, static_cast<unsigned long long>(m.maxChanges),
              m.timeoutMs);
  std::printf("[monitor] detenido: %s\n", reason.c_str());
  if (tally.reads > 1) {
    std::printf("[monitor] lecturas: %llu (una cada %.1f ms de media)\n",
                static_cast<unsigned long long>(tally.reads), secs * 1000.0 / static_cast<double>(tally.reads - 1));
  }
  if (m.isAmmo) {
    std::printf("[monitor-ammo] disparos: %lld | recargas: %llu\n", static_cast<long long>(tally.shots),
                static_cast<unsigned long long>(tally.reloads));
  }
  return reason == "read_failed" ? 1 : 0;
}
