// A small line editor for the group chat: the line being typed stays at the
// bottom of the terminal while messages scroll above it. Plain ANSI, no
// library. The editing state is separate from the terminal, so it is
// unit-tested.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <termios.h>

// Columns a code point takes in a terminal: 0 (combining, zero-width),
// 2 (East Asian wide, most emoji) or 1.
int codePointWidth(uint32_t cp);
size_t textWidth(const std::string& utf8);

class LineEditor {
public:
	// Feeds raw keyboard bytes. Completed lines (Enter) are appended to
	// `lines`; Ctrl-C, or Ctrl-D on an empty line, sets `quit`. Returns true
	// when the visible line changed.
	bool feed(const char* data, size_t n, std::vector<std::string>& lines, bool& quit);

	// The escape sequence that redraws the input line ("> " + text) on a
	// terminal `cols` wide, scrolling sideways to keep the cursor visible.
	std::string render(size_t cols) const;

	const std::string& text() const { return buf_; }
	size_t cursor() const { return cur_; } // byte offset

private:
	void insert(const std::string& s);
	void backspace();
	void deleteAt();
	void left();
	void right();
	void killToStart();
	void killToEnd();
	void killWord();
	void historyUp();
	void historyDown();
	bool key(const std::string& seq, std::vector<std::string>& lines, bool& quit);

	std::string buf_;
	size_t      cur_ = 0;
	std::string pending_; // an incomplete escape sequence or UTF-8 character
	std::vector<std::string> history_;
	size_t      histPos_ = 0;
	std::string histSaved_;
};

// Puts a terminal in raw mode (no echo, byte at a time, no signals from
// Ctrl-C) for its lifetime.
class RawTerminal {
public:
	explicit RawTerminal(int fd);
	~RawTerminal();
	RawTerminal(const RawTerminal&)            = delete;
	RawTerminal& operator=(const RawTerminal&) = delete;
	bool active() const { return active_; }

private:
	int  fd_;
	bool active_ = false;
	termios saved_{};
};

// Width of the terminal on `fd`, or 80.
size_t terminalColumns(int fd);
