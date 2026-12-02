#include "test.hpp"

#include <cstring>

// Runs every registered TEST, or only those whose name contains argv[1].
int main(int argc, char** argv) {
	const char* filter = argc > 1 ? argv[1] : nullptr;
	int run = 0, failed = 0;
	for (const auto& c : t::registry()) {
		if (filter && !std::strstr(c.name, filter)) continue;
		int before = t::failures();
		c.fn();
		++run;
		bool ok = t::failures() == before;
		if (!ok) ++failed;
		std::cout << (ok ? "  ok    " : "  FAIL  ") << c.name << "\n";
	}
	std::cout << "\n" << run << " tests, " << failed << " failed\n";
	return failed ? 1 : 0;
}
