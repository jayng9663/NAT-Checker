// Terminal color control.
//
// All output is written with the CLR_* escape literals from colors.hpp. When
// color is off, std::cout / std::cerr get a filtering stream buffer that drops
// ANSI escape sequences, so the rest of the code never has to check.
#pragma once

enum class ColorMode { Auto, Always, Never };

// Auto: color on a stream only if it is a terminal and NO_COLOR is unset.
void setupColor(ColorMode mode);
