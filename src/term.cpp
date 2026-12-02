#include "term.hpp"

#include <cstdlib>
#include <iostream>
#include <streambuf>
#include <string>

#include <arpa/inet.h>

#include <unistd.h>

namespace {

bool gColor[3] = {true, true, true}; // by file descriptor
bool gHide = false;

// Forwards characters to `out`, dropping CSI escape sequences (ESC '[' ... final).
class AnsiStripBuf : public std::streambuf {
public:
	explicit AnsiStripBuf(std::streambuf* out) : out_(out) {}

protected:
	int_type overflow(int_type ch) override {
		if (traits_type::eq_int_type(ch, traits_type::eof())) return traits_type::not_eof(ch);
		char c = traits_type::to_char_type(ch);
		switch (state_) {
			case State::Text:
				if (c == '\033') { state_ = State::Esc; return ch; }
				return out_->sputc(c);
			case State::Esc:
				state_ = (c == '[') ? State::Csi : State::Text;
				return ch;
			case State::Csi:
				if (c >= 0x40 && c <= 0x7e) state_ = State::Text; // final byte
				return ch;
		}
		return ch;
	}
	int sync() override { return out_->pubsync(); }

private:
	enum class State { Text, Esc, Csi };
	std::streambuf* out_;
	State           state_ = State::Text;
};

void strip(std::ostream& os) {
	// Leaked on purpose: must outlive every static destructor that may print.
	auto* buf = new AnsiStripBuf(os.rdbuf());
	os.rdbuf(buf);
}

bool isHexDigit(char c) {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
bool isAddrChar(char c) { return isHexDigit(c) || c == ':' || c == '.'; }
bool isWordChar(char c) {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

void star(std::string& s, size_t from, size_t to) {
	for (size_t i = from; i < to; ++i)
		if (isHexDigit(s[i])) s[i] = '*';
}

bool isV4(const std::string& s) {
	in_addr a;
	size_t dots = 0;
	for (char c : s) dots += c == '.';
	return dots == 3 && inet_pton(AF_INET, s.c_str(), &a) == 1;
}

// Buffers a line at a time (an address is never split across writes of
// one line) and masks it on the way out.
class HideIpBuf : public std::streambuf {
public:
	explicit HideIpBuf(std::streambuf* out) : out_(out) {}

protected:
	int_type overflow(int_type ch) override {
		if (traits_type::eq_int_type(ch, traits_type::eof())) return traits_type::not_eof(ch);
		char c = traits_type::to_char_type(ch);
		line_ += c;
		if (c == '\n' || line_.size() > 4096) flushLine();
		return ch;
	}
	int sync() override {
		flushLine();
		return out_->pubsync();
	}

private:
	void flushLine() {
		if (line_.empty()) return;
		std::string m = maskIps(line_);
		out_->sputn(m.data(), static_cast<std::streamsize>(m.size()));
		line_.clear();
	}
	std::streambuf* out_;
	std::string     line_;
};

} // namespace

std::string maskIps(const std::string& text) {
	std::string s = text;
	size_t i = 0;
	size_t afterEsc = std::string::npos; // first index after a color escape
	while (i < s.size()) {
		if (s[i] == '\033' && i + 1 < s.size() && s[i + 1] == '[') {
			i += 2;
			while (i < s.size() && !(s[i] >= 0x40 && s[i] <= 0x7e)) ++i;
			afterEsc = ++i;
			continue;
		}
		if (!isAddrChar(s[i])) { ++i; continue; }
		size_t j = i;
		while (j < s.size() && isAddrChar(s[j])) ++j;
		// A run glued to other letters is part of a word ("v1.2.3.4x"), not an
		// address; the end of a color escape ("\033[36m") is not a letter.
		bool glued = (i > 0 && i != afterEsc && isWordChar(s[i - 1])) ||
		             (j < s.size() && isWordChar(s[j]));
		std::string run = s.substr(i, j - i);
		size_t colons = 0;
		for (char c : run) colons += c == ':';
		in6_addr a6;
		if (!glued && colons >= 2 && inet_pton(AF_INET6, run.c_str(), &a6) == 1) {
			star(s, i, j);
		} else if (!glued) {
			// "203.0.113.45:5000": check each ':'-separated piece for IPv4.
			size_t k = i;
			while (k < j) {
				size_t e = s.find(':', k);
				if (e == std::string::npos || e > j) e = j;
				if (isV4(s.substr(k, e - k))) star(s, k, e);
				k = e + 1;
			}
		}
		i = j;
	}
	return s;
}

std::string forTerminal(const std::string& text, int fd) {
	std::string s;
	if (fd >= 0 && fd < 3 && !gColor[fd]) {
		// Drop SGR sequences (ESC [ ... m); keep cursor movement and erasing.
		for (size_t i = 0; i < text.size(); ++i) {
			if (text[i] == '\033' && i + 1 < text.size() && text[i + 1] == '[') {
				size_t j = i + 2;
				while (j < text.size() && !(text[j] >= 0x40 && text[j] <= 0x7e)) ++j;
				if (j < text.size() && text[j] == 'm') { i = j; continue; }
			}
			s += text[i];
		}
	} else {
		s = text;
	}
	return gHide ? maskIps(s) : s;
}

void hideIps() {
	gHide = true;
	// Leaked on purpose, like the color filter.
	std::cout.rdbuf(new HideIpBuf(std::cout.rdbuf()));
	std::cerr.rdbuf(new HideIpBuf(std::cerr.rdbuf()));
}

void setupColor(ColorMode mode) {
	if (mode == ColorMode::Always) return;
	const char* nc = std::getenv("NO_COLOR");
	bool noColorEnv = nc && *nc;
	if (mode == ColorMode::Never || noColorEnv || !isatty(STDOUT_FILENO)) { strip(std::cout); gColor[1] = false; }
	if (mode == ColorMode::Never || noColorEnv || !isatty(STDERR_FILENO)) { strip(std::cerr); gColor[2] = false; }
}
