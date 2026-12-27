#pragma once

#include "features/config.hpp"

#include <cstdint>
#include <string>
#include <vector>

bool ParseNumber(const std::string& str, int defaultBase, std::int64_t& out);
bool ParseOffsetList(const std::string& s, std::vector<std::int64_t>& out);
void PrintUsage(const char* exe);

enum class ParseOutcome { Run, Help, Version, Error };

ParseOutcome ParseArgs(int argc, char** argv, Config& c);
