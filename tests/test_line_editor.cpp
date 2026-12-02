#include "test.hpp"

#include "line_editor.hpp"

namespace {

struct Ed {
	LineEditor e;
	std::vector<std::string> lines;
	bool quit = false;
	void type(const std::string& s) { e.feed(s.data(), s.size(), lines, quit); }
};

} // namespace

TEST(editor_typing_and_moving) {
	Ed ed;
	ed.type("helo");
	ed.type("\x1b[D");      // left
	ed.type("l");
	CHECK_EQ(ed.e.text(), std::string("hello"));
	ed.type("\x01X\x05!");  // home, X, end, !
	CHECK_EQ(ed.e.text(), std::string("Xhello!"));
	ed.type("\x7f\x7f");    // backspace twice
	CHECK_EQ(ed.e.text(), std::string("Xhell"));
	ed.type("\x1b[H\x1b[3~"); // home, delete
	CHECK_EQ(ed.e.text(), std::string("hell"));
	ed.type("\r");
	CHECK_EQ(ed.lines.size(), 1u);
	CHECK_EQ(ed.lines[0], std::string("hell"));
	CHECK_EQ(ed.e.text(), std::string(""));
	ed.type("\r");          // empty lines are not sent
	CHECK_EQ(ed.lines.size(), 1u);
}

TEST(editor_utf8_and_split_input) {
	Ed ed;
	std::string s = "世界👋";
	for (char c : s) ed.type(std::string(1, c)); // arrives one byte at a time
	CHECK_EQ(ed.e.text(), s);
	ed.type("\x7f");
	CHECK_EQ(ed.e.text(), std::string("世界"));
	ed.type("\x1b");        // an escape sequence split across reads
	ed.type("[D");
	ed.type("x");
	CHECK_EQ(ed.e.text(), std::string("世x界"));
	CHECK_EQ(textWidth("世x界"), 5u);
}

TEST(editor_kill_history_quit) {
	Ed ed;
	ed.type("one two three");
	ed.type("\x17");        // Ctrl-W
	CHECK_EQ(ed.e.text(), std::string("one two "));
	ed.type("\x15");        // Ctrl-U
	CHECK_EQ(ed.e.text(), std::string(""));
	ed.type("first\rsecond\r");
	ed.type("\x1b[A");
	CHECK_EQ(ed.e.text(), std::string("second"));
	ed.type("\x1b[A");
	CHECK_EQ(ed.e.text(), std::string("first"));
	ed.type("\x1b[B\x1b[B");
	CHECK_EQ(ed.e.text(), std::string(""));
	ed.type("abc\x04");     // Ctrl-D on a non-empty line: delete, not quit
	CHECK(!ed.quit);
	ed.type("\x15\x04");
	CHECK(ed.quit);
	Ed c;
	c.type("x\x03");
	CHECK(c.quit);
}

TEST(editor_render_scrolls_sideways) {
	Ed ed;
	std::string r = ed.e.render(80);
	CHECK(r.find("> ") != std::string::npos);
	ed.type(std::string(200, 'a') + "END");
	r = ed.e.render(40);
	CHECK(r.find("END") != std::string::npos);  // cursor at the end stays visible
	CHECK(textWidth(r) < 60);
	ed.type("\x01");
	r = ed.e.render(40);
	CHECK(r.find("END") == std::string::npos);  // back at the start
}
