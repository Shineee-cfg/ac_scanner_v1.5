cmake_minimum_required(VERSION 3.15)
project(ac_mem_scanner LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
# Runtime estático en MSVC (/MT), como el comando `cl` de siempre.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# Núcleo reutilizable: no depende de la CLI.
add_library(ac_core STATIC
  src/platform/process.cpp
  src/platform/format.cpp
  src/core/target.cpp
  src/core/walk.cpp
  src/core/memory.cpp
  src/core/regions.cpp
  src/core/scan.cpp
  src/core/ptrchain.cpp
  src/features/viewmatrix.cpp
  src/features/refs.cpp
  src/features/inspect.cpp
  src/features/scan_generic.cpp
  src/features/monitor.cpp
)
target_include_directories(ac_core PUBLIC src)

add_executable(ac_mem_scanner
  src/main.cpp
  src/cli/args.cpp
)
target_link_libraries(ac_mem_scanner PRIVATE ac_core)

foreach(tgt ac_core ac_mem_scanner)
  if(MSVC)
    target_compile_options(${tgt} PRIVATE /W4 /utf-8)
  else()
    target_compile_options(${tgt} PRIVATE -Wall -Wextra)
  endif()
endforeach()

if(MINGW)
  target_link_options(ac_mem_scanner PRIVATE -static)
endif()

# Pruebas de la lógica que no necesita un proceso objetivo:
#   cmake -S . -B build -DAC_BUILD_TESTS=ON && cmake --build build && ctest --test-dir build
option(AC_BUILD_TESTS "Compilar las pruebas" OFF)
if(AC_BUILD_TESTS)
  enable_testing()
  add_executable(ac_tests tests/test_core.cpp src/cli/args.cpp)
  target_link_libraries(ac_tests PRIVATE ac_core)
  if(MINGW)
    target_link_options(ac_tests PRIVATE -static)
  endif()
  add_test(NAME core COMMAND ac_tests)
endif()
