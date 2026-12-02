#include "line_editor.hpp"

#include <sys/ioctl.h>
#include <unistd.h>

namespace {

// Length of the UTF-8 sequence starting with `c` (1 for anything invalid,
// so a stray byte is still handled one at a time).
size_t seqLen(unsigned char c) {
	if (c < 0x80) return 1;
	if ((c & 0xE0) == 0xC0) return 2;
	if ((c & 0xF0) == 0xE0) return 3;
	if ((c & 0xF8) == 0xF0) return 4;
	return 1;
}

uint32_t decodeAt(const std::string& s, size_t i, size_t& len) {
	unsigned char c = static_cast<unsigned char>(s[i]);
	len = seqLen(c);
	if (i + len > s.size()) { len = 1; return c; }
	uint32_t cp = len == 1 ? c : len == 2 ? (c & 0x1F) : len == 3 ? (c & 0x0F) : (c & 0x07);
	for (size_t k = 1; k < len; ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3F);
	return cp;
}

bool isCont(char c) { return (static_cast<unsigned char>(c) & 0xC0) == 0x80; }

} // namespace

int codePointWidth(uint32_t cp) {
	if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) return 0;
	if ((cp >= 0x0300 && cp <= 0x036F) || (cp >= 0x200B && cp <= 0x200F) ||
		(cp >= 0xFE00 && cp <= 0xFE0F) || cp == 0x200D)
		return 0;
	if ((cp >= 0x1100 && cp <= 0x115F) || (cp >= 0x2E80 && cp <= 0xA4CF) ||
		(cp >= 0xAC00 && cp <= 0xD7A3) || (cp >= 0xF900 && cp <= 0xFAFF) ||
		(cp >= 0xFE30 && cp <= 0xFE4F) || (cp >= 0xFF00 && cp <= 0xFF60) ||
		(cp >= 0xFFE0 && cp <= 0xFFE6) || (cp >= 0x1F300 && cp <= 0x1F64F) ||
		(cp >= 0x1F900 && cp <= 0x1F9FF) || (cp >= 0x20000 && cp <= 0x3FFFD))
		return 2;
	return 1;
}

size_t textWidth(const std::string& s) {
	size_t w = 0;
	for (size_t i = 0; i < s.size();) {
		size_t len;
		w += static_cast<size_t>(codePointWidth(decodeAt(s, i, len)));
		i += len;
	}
	return w;
}

// ── editing ─────────────────────────────────────────────────────────────────

void LineEditor::insert(const std::string& s) {
	buf_.insert(cur_, s);
	cur_ += s.size();
}

void LineEditor::left() {
	if (cur_ == 0) return;
	do --cur_; while (cur_ > 0 && isCont(buf_[cur_]));
}

void LineEditor::right() {
	if (cur_ >= buf_.size()) return;
	do ++cur_; while (cur_ < buf_.size() && isCont(buf_[cur_]));
}

void LineEditor::backspace() {
	size_t end = cur_;
	left();
	buf_.erase(cur_, end - cur_);
}

void LineEditor::deleteAt() {
	if (cur_ >= buf_.size()) return;
	size_t start = cur_;
	right();
	buf_.erase(start, cur_ - start);
	cur_ = start;
}

void LineEditor::killToStart() { buf_.erase(0, cur_); cur_ = 0; }
void LineEditor::killToEnd() { buf_.erase(cur_); }

void LineEditor::killWord() {
	size_t end = cur_;
	while (cur_ > 0 && buf_[cur_ - 1] == ' ') --cur_;
	while (cur_ > 0 && buf_[cur_ - 1] != ' ') left();
	buf_.erase(cur_, end - cur_);
}

void LineEditor::historyUp() {
	if (histPos_ == 0) return;
	if (histPos_ == history_.size()) histSaved_ = buf_;
	buf_ = history_[--histPos_];
	cur_ = buf_.size();
}

void LineEditor::historyDown() {
	if (histPos_ >= history_.size()) return;
	++histPos_;
	buf_ = histPos_ == history_.size() ? histSaved_ : history_[histPos_];
	cur_ = buf_.size();
}

// One key: a control byte, an escape sequence or one UTF-8 character.
bool LineEditor::key(const std::string& k, std::vector<std::string>& lines, bool& quit) {
	const std::string before = buf_;
	const size_t beforeCur = cur_;
	unsigned char c = static_cast<unsigned char>(k[0]);
	if (k.size() > 1 && c == 0x1b) {
		// CSI / SS3: ESC [ ... final, or ESC O final.
		char fin = k.back();
		std::string params = k.substr(2, k.size() - 3);
		if (fin == 'A') historyUp();
		else if (fin == 'B') historyDown();
		else if (fin == 'C') right();
		else if (fin == 'D') left();
		else if (fin == 'H') cur_ = 0;
		else if (fin == 'F') cur_ = buf_.size();
		else if (fin == '~') {
			if (params == "1" || params == "7") cur_ = 0;
			else if (params == "4" || params == "8") cur_ = buf_.size();
			else if (params == "3") deleteAt();
		}
	} else if (c == '\r' || c == '\n') {
		if (!buf_.empty()) {
			lines.push_back(buf_);
			if (history_.empty() || history_.back() != buf_) history_.push_back(buf_);
			if (history_.size() > 100) history_.erase(history_.begin());
		}
		histPos_ = history_.size();
		histSaved_.clear();
		buf_.clear();
		cur_ = 0;
		return true;
	} else if (c == 0x03) {
		quit = true;
	} else if (c == 0x04) {
		if (buf_.empty()) quit = true;
		else deleteAt();
	} else if (c == 0x7f || c == 0x08) {
		backspace();
	} else if (c == 0x01) {
		cur_ = 0;
	} else if (c == 0x05) {
		cur_ = buf_.size();
	} else if (c == 0x02) {
		left();
	} else if (c == 0x06) {
		right();
	} else if (c == 0x15) {
		killToStart();
	} else if (c == 0x0b) {
		killToEnd();
	} else if (c == 0x17) {
		killWord();
	} else if (c == '\t') {
		insert(" ");
	} else if (c >= 0x20 && c != 0x7f) {
		insert(k);
	}
	return buf_ != before || cur_ != beforeCur;
}

bool LineEditor::feed(const char* data, size_t n, std::vector<std::string>& lines, bool& quit) {
	bool changed = false;
	pending_.append(data, n);
	size_t i = 0;
	while (i < pending_.size()) {
		unsigned char c = static_cast<unsigned char>(pending_[i]);
		size_t len = 1;
		if (c == 0x1b) {
			if (i + 1 >= pending_.size()) break; // wait for the rest
			char t = pending_[i + 1];
			if (t == '[') {
				size_t j = i + 2;
				while (j < pending_.size() && !(pending_[j] >= 0x40 && pending_[j] <= 0x7e)) ++j;
				if (j >= pending_.size()) break;
				len = j - i + 1;
			} else if (t == 'O') {
				if (i + 2 >= pending_.size()) break;
				len = 3;
			} else {
				len = 1; // a lone ESC: ignored below
			}
		} else if (c >= 0x80) {
			len = seqLen(c);
			if (i + len > pending_.size()) break;
		}
		std::string k = pending_.substr(i, len);
		if (!(k.size() == 1 && c == 0x1b)) changed |= key(k, lines, quit);
		i += len;
		if (quit) break;
	}
	pending_.erase(0, i);
	if (pending_.size() > 32) pending_.clear(); // never let garbage pile up
	return changed;
}

std::string LineEditor::render(size_t cols) const {
	const std::string prompt = "> ";
	const size_t avail = cols > prompt.size() + 11 ? cols - prompt.size() - 1 : 10;

	// Characters with their byte offsets and widths.
	struct Ch { size_t at, len; int w; };
	std::vector<Ch> chars;
	size_t curChar = 0;
	for (size_t i = 0; i < buf_.size();) {
		size_t len;
		int w = codePointWidth(decodeAt(buf_, i, len));
		if (i < cur_) curChar = chars.size() + 1;
		chars.push_back({i, len, w});
		i += len;
	}
	if (cur_ == 0) curChar = 0;

	// First visible character: as far left as possible with the cursor in view.
	size_t start = 0, widthToCursor = 0;
	for (size_t k = 0; k < curChar; ++k) widthToCursor += static_cast<size_t>(chars[k].w);
	while (widthToCursor > avail && start < curChar) {
		widthToCursor -= static_cast<size_t>(chars[start].w);
		++start;
	}
	std::string shown;
	size_t width = 0;
	for (size_t k = start; k < chars.size(); ++k) {
		if (width + static_cast<size_t>(chars[k].w) > avail) break;
		width += static_cast<size_t>(chars[k].w);
		shown.append(buf_, chars[k].at, chars[k].len);
	}

	std::string out = "\r\033[2K" + prompt + shown + "\r";
	size_t col = prompt.size() + widthToCursor;
	if (col > 0) out += "\033[" + std::to_string(col) + "C";
	return out;
}

// ── terminal ────────────────────────────────────────────────────────────────

RawTerminal::RawTerminal(int fd) : fd_(fd) {
	if (!isatty(fd) || tcgetattr(fd, &saved_) != 0) return;
	termios raw = saved_;
	raw.c_lflag &= static_cast<tcflag_t>(~(ECHO | ICANON | ISIG | IEXTEN));
	raw.c_iflag &= static_cast<tcflag_t>(~(IXON | ICRNL));
	raw.c_cc[VMIN]  = 1;
	raw.c_cc[VTIME] = 0;
	active_ = tcsetattr(fd, TCSAFLUSH, &raw) == 0;
}

RawTerminal::~RawTerminal() {
	if (active_) tcsetattr(fd_, TCSAFLUSH, &saved_);
}

size_t terminalColumns(int fd) {
	winsize ws{};
	if (ioctl(fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) return ws.ws_col;
	return 80;
}
