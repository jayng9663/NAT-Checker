// Minimal streaming JSON writer (pretty-printed, RFC 8259 string escaping).
//
//   JsonWriter j(std::cout);
//   j.beginObject().key("a").value(1).key("b").beginArray().value("x").endArray().endObject();
#pragma once

#include <cstdint>
#include <ostream>
#include <string>
#include <vector>

struct StunAddress;

std::string jsonEscape(const std::string& s); // without surrounding quotes

class JsonWriter {
public:
	explicit JsonWriter(std::ostream& os) : os_(os) {}

	JsonWriter& beginObject();
	JsonWriter& endObject();
	JsonWriter& beginArray();
	JsonWriter& endArray();
	JsonWriter& key(const std::string& k);

	JsonWriter& value(const std::string& s);
	JsonWriter& value(const char* s);
	JsonWriter& value(bool b);
	JsonWriter& value(int64_t n);
	JsonWriter& value(int n) { return value(static_cast<int64_t>(n)); }
	JsonWriter& value(double d, int decimals);
	JsonWriter& null();
	// {"ip": "...", "port": n} or null when invalid.
	JsonWriter& value(const StunAddress& a);

private:
	void before();      // comma + newline/indent before a value or key
	void close(char c);

	std::ostream&     os_;
	std::vector<bool> first_;     // per open container: nothing written yet
	bool              afterKey_ = false;
};
