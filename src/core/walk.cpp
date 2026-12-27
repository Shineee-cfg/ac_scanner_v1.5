#include "core/walk.hpp"

#include <algorithm>

bool WalkChunks(std::uint64_t cur, std::uint64_t end, std::size_t chunk, std::size_t overlap, std::size_t page,
                std::vector<std::uint8_t>& buf, const ReadFn& rd, std::uint64_t& scanned, const ChunkFn& cb) {
  if (buf.size() < chunk) buf.resize(chunk);
  while (cur < end) {
    const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(chunk, end - cur));
    std::size_t got = std::min(rd(cur, buf.data(), want), want);
    // ReadProcessMemory puede no devolver nada aunque solo falle una página: se completa el
    // bloque página a página hasta la primera que no se pueda leer.
    while (got < want) {
      const std::uint64_t at = cur + got;
      const std::size_t step = static_cast<std::size_t>(std::min<std::uint64_t>(page - at % page, want - got));
      const std::size_t n = std::min(rd(at, buf.data() + got, step), step);
      got += n;
      if (n < step) break;
    }
    if (got == 0) {  // la página de `cur` es ilegible
      cur += std::min<std::uint64_t>(page - cur % page, end - cur);
      continue;
    }
    std::size_t posLimit = got;
    if (got == want && cur + want < end && got > overlap) posLimit = got - overlap;  // quedan más: se solapa
    scanned += posLimit;
    if (!cb(cur, buf.data(), got, posLimit)) return false;
    cur += posLimit;
  }
  return true;
}
