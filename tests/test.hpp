// Minimal self-registering unit-test harness (no external dependencies).
//
//   TEST(name) { CHECK(cond); CHECK_EQ(a, b); }
//
// Every TEST in every linked file is run by tests/test_main.cpp.
#pragma once

#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace t {

struct Case {
	const char*           name;
	std::function<void()> fn;
};

inline std::vector<Case>& registry() {
	static std::vector<Case> r;
	return r;
}

inline int& failures() {
	static int f = 0;
	return f;
}

struct Registrar {
	Registrar(const char* name, std::function<void()> fn) {
		registry().push_back({name, std::move(fn)});
	}
};

inline void fail(const char* file, int line, const std::string& msg) {
	++failures();
	std::cerr << "    " << file << ":" << line << ": " << msg << "\n";
}

template <typename A, typename B>
void checkEq(const A& a, const B& b, const char* ea, const char* eb,
		const char* file, int line) {
	if (!(a == b)) {
		std::ostringstream os;
		os << "CHECK_EQ(" << ea << ", " << eb << ") failed: " << a << " != " << b;
		fail(file, line, os.str());
	}
}

} // namespace t

#define T_CAT2(a, b) a##b
#define T_CAT(a, b)  T_CAT2(a, b)

#define TEST(name)                                                         \
	static void T_CAT(test_, name)();                                      \
	static ::t::Registrar T_CAT(reg_, name)(#name, T_CAT(test_, name));    \
	static void T_CAT(test_, name)()

#define CHECK(cond)                                                        \
	do {                                                                   \
		if (!(cond)) ::t::fail(__FILE__, __LINE__, "CHECK(" #cond ") failed"); \
	} while (0)

#define CHECK_EQ(a, b) ::t::checkEq((a), (b), #a, #b, __FILE__, __LINE__)
