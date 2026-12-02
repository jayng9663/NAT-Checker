// Terminal color control.
//
// All output is written with the CLR_* escape literals from colors.hpp. When
// color is off, std::cout / std::cerr get a filtering stream buffer that drops
// ANSI escape sequences, so the rest of the code never has to check.
#pragma once

#include <string>

enum class ColorMode { Auto, Always, Never };

// Auto: color on a stream only if it is a terminal and NO_COLOR is unset.
void setupColor(ColorMode mode);

// --hide-ip: from now on every IPv4 and IPv6 address written to std::cout or
// std::cerr has its digits replaced by '*' ("203.0.113.45:5000" →
// "***.*.***.**:5000"), for demos and screenshots. Lengths are kept, so
// tables stay aligned. Call after setupColor().
void hideIps();

// The masking itself, on one piece of text.
std::string maskIps(const std::string& text);

// For text written straight to a terminal file descriptor (the chat screen,
// which needs cursor movement that the stream filters would strip): drops
// only the color codes when color is off for that stream, and masks
// addresses after hideIps().
std::string forTerminal(const std::string& text, int fd);
