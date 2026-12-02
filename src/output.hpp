// Terminal rendering of the banner, usage text, and detection result.
#pragma once

#include "nat_detector.hpp"

void printBanner();
void printUsage(const char* prog);
void printPeerUsage(const char* prog);
void printGroupUsage(const char* prog);
void printServeUsage(const char* prog);
void printResult(const NatCheckResult& r);

class JsonWriter;
// Write `r` as the members of the currently open JSON object.
void writeResultJson(JsonWriter& j, const NatCheckResult& r);
