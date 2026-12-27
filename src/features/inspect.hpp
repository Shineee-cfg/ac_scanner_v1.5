#pragma once

// Volcado de localplayer/entitylist y cadenas de punteros.

#include "core/target.hpp"
#include "features/config.hpp"

bool DumpPlayer(const Target& t, Addr obj, const Config& c);
int InspectDefault(const Target& t, const Config& c);
int RunChain(const Target& t, const Config& c);
