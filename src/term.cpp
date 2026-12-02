#include "term.hpp"

#include <cstdlib>
#include <iostream>
#include <streambuf>

#include <unistd.h>

namespace {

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

} // namespace

void setupColor(ColorMode mode) {
	if (mode == ColorMode::Always) return;
	const char* nc = std::getenv("NO_COLOR");
	bool noColorEnv = nc && *nc;
	if (mode == ColorMode::Never || noColorEnv || !isatty(STDOUT_FILENO)) strip(std::cout);
	if (mode == ColorMode::Never || noColorEnv || !isatty(STDERR_FILENO)) strip(std::cerr);
}
