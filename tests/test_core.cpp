// Pruebas de la lógica que no necesita un proceso objetivo: argumentos, recorrido por bloques,
// patrones y evaluador de view matrix.
//
//   g++ -std=c++17 -static -Isrc tests/test_core.cpp src/cli/args.cpp src/core/*.cpp src/platform/*.cpp src/features/*.cpp -o tests.exe

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "cli/args.hpp"
#include "core/walk.hpp"
#include "features/refs.hpp"
#include "features/viewmatrix.hpp"

static int g_failed = 0, g_total = 0;
#define CHECK(x)                                                        \
  do {                                                                  \
    ++g_total;                                                          \
    if (!(x)) { ++g_failed; std::printf("FALLO línea %d: %s\n", __LINE__, #x); } \
  } while (0)

static ParseOutcome Parse(std::vector<std::string> args, Config& c) {
  args.insert(args.begin(), "ac_mem_scanner");
  std::vector<char*> argv;
  for (std::string& a : args) argv.push_back(&a[0]);
  return ParseArgs(static_cast<int>(argv.size()), argv.data(), c);
}

static bool Rejects(const std::vector<std::string>& args) {
  Config c;
  return Parse(args, c) == ParseOutcome::Error;
}

static void TestNumbers() {
  std::int64_t v = 0;
  CHECK(ParseNumber("17E0A8", 16, v) && v == 0x17E0A8);
  CHECK(ParseNumber("0x10", 10, v) && v == 16);
  CHECK(ParseNumber("-5", 10, v) && v == -5);
  for (const char* bad : {"", "-", "--5", "-0x-1", "0x0x10", " 12", "12 ", "1.5", "0x", "0xFFFFFFFFFFFFFFFF"}) {
    CHECK(!ParseNumber(bad, 10, v));
  }
  CHECK(Rejects({"--scan-i32", "5000000000"}));
  CHECK(Rejects({"--scan-i32", "3000000000"}));
  CHECK(Rejects({"--scan-f32", ""}));
  CHECK(Rejects({"--scan-f32", "nan"}));
  CHECK(Rejects({"--scan-f32", "1e60"}));
  CHECK(Rejects({"--max-ents", "4294967296"}));
  CHECK(Rejects({"--chain-type", "i64"}));
  CHECK(Rejects({"--scan-ref", "-1"}));
  Config c;
  CHECK(Parse({"--scan-i32", "0xFFFFFFFF"}, c) == ParseOutcome::Run && c.scanI32 == 0xFFFFFFFFll);
}

static void TestMonitorArgs() {
  Config a;
  CHECK(Parse({"--monitor", "17E0A8", "100"}, a) == ParseOutcome::Run);
  CHECK(a.monitor.enabled && a.monitor.isRva && a.monitor.addr == 0x17E0A8 && a.monitor.maxChanges == 20);
  Config b;
  CHECK(Parse({"--monitor-ammo", "50", "--off-ammo", "0x150"}, b) == ParseOutcome::Run);
  CHECK(b.monitor.isAmmo && b.offAmmo == 0x150 && b.monitor.maxChanges == 0);
  Config c;
  CHECK(Parse({"--monitor-changes", "7", "--monitor-ammo", "50", "--off-ammo", "150"}, c) == ParseOutcome::Run);
  CHECK(c.monitor.maxChanges == 7);
  Config d;
  CHECK(Parse({"--monitor-addr", "0x0", "100"}, d) == ParseOutcome::Run);
  CHECK(Rejects({"--monitor-ammo", "50"}));
  CHECK(Rejects({"--monitor", "1", "100", "--monitor-addr", "2", "100"}));
  CHECK(Rejects({"--monitor-ammo", "50", "--off-ammo", "1", "--monitor", "1", "100"}));
  CHECK(Rejects({"--monitor", "1", "0"}));
  CHECK(Rejects({"--monitor", "1", "60001"}));
  CHECK(Rejects({"--monitor", "1", "100", "--monitor-changes", "1001"}));
  CHECK(Rejects({"--monitor", "1", "100", "--monitor-timeout", "600001"}));
}

// Memoria simulada con páginas ilegibles. Como ReadProcessMemory, no devuelve nada si el rango
// pedido toca una de ellas.
static void TestWalk() {
  const std::size_t page = 16, chunk = 64, overlap = 3, size = 320;
  std::vector<std::uint8_t> mem(size);
  for (std::size_t i = 0; i < size; ++i) mem[i] = static_cast<std::uint8_t>(i);
  const std::vector<std::vector<std::size_t>> cases = {{}, {0}, {2}, {3}, {4}, {19}, {5, 6, 7, 8, 9, 10}, {1, 3, 5}};
  for (const auto& badPages : cases) {
    std::vector<bool> readable(size, true);
    for (std::size_t p : badPages)
      for (std::size_t i = p * page; i < (p + 1) * page; ++i) readable[i] = false;
    const ReadFn rd = [&](std::uint64_t a, void* out, std::size_t n) -> std::size_t {
      for (std::size_t i = 0; i < n; ++i)
        if (!readable[static_cast<std::size_t>(a) + i]) return 0;
      std::memcpy(out, &mem[static_cast<std::size_t>(a)], n);
      return n;
    };
    std::vector<int> seen(size, 0);
    bool dataOk = true;
    std::vector<std::uint8_t> buf;
    std::uint64_t scanned = 0;
    CHECK(WalkChunks(0, size, chunk, overlap, page, buf, rd, scanned,
                     [&](std::uint64_t base, const std::uint8_t* b, std::size_t got, std::size_t posLimit) {
                       for (std::size_t i = 0; i < posLimit; ++i) ++seen[static_cast<std::size_t>(base) + i];
                       for (std::size_t i = 0; i < got; ++i)
                         if (b[i] != mem[static_cast<std::size_t>(base) + i]) dataOk = false;
                       // Toda ventana de overlap+1 bytes legibles debe caber entera en el bloque.
                       for (std::size_t i = 0; i < posLimit; ++i) {
                         const std::size_t at = static_cast<std::size_t>(base) + i;
                         if (at + overlap < size && readable[at + overlap] && i + overlap >= got) dataOk = false;
                       }
                       return true;
                     }));
    CHECK(dataOk);
    std::size_t expected = 0;
    bool once = true;
    for (std::size_t i = 0; i < size; ++i) {
      if (seen[i] != (readable[i] ? 1 : 0)) once = false;
      if (readable[i]) ++expected;
    }
    CHECK(once);  // cada byte legible exactamente una vez, ninguno ilegible
    CHECK(scanned == expected);
  }
}

static void TestPatternAndMatrix() {
  BytePattern p;
  std::string err;
  CHECK(ParseHexPattern("8B 45 ?? 50", p, err) && p.size() == 4 && p.mask[2] == 0);
  CHECK(!ParseHexPattern("??", p, err));
  CHECK(!ParseHexPattern("8", p, err));

  const float identity[16] = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1};
  const float camera[16] = {1, 0, 0, 0, 0, 1.33f, 0, 0, 0, 0, -1.001f, -1, 0.5f, 0, -0.2f, 0};
  CHECK(!EvaluateMatrix(identity, 0.05).pass());
  CHECK(EvaluateMatrix(camera, 0.05).pass());
}

int main() {
  TestNumbers();
  TestMonitorArgs();
  TestWalk();
  TestPatternAndMatrix();
  std::printf("\n%d de %d comprobaciones correctas\n", g_total - g_failed, g_total);
  return g_failed ? 1 : 0;
}
