#include "json.hpp"

#include "address.hpp"

#include <cmath>
#include <cstdio>

std::string jsonEscape(const std::string& s) {
	std::string out;
	out.reserve(s.size() + 2);
	for (unsigned char c : s) {
		switch (c) {
			case '"':  out += "\\\""; break;
			case '\\': out += "\\\\"; break;
			case '\b': out += "\\b";  break;
			case '\f': out += "\\f";  break;
			case '\n': out += "\\n";  break;
			case '\r': out += "\\r";  break;
			case '\t': out += "\\t";  break;
			default:
				if (c < 0x20) {
					char buf[8];
					std::snprintf(buf, sizeof(buf), "\\u%04x", c);
					out += buf;
				} else {
					out += static_cast<char>(c);
				}
		}
	}
	return out;
}

void JsonWriter::before() {
	if (afterKey_) { afterKey_ = false; return; }
	if (first_.empty()) return;
	if (!first_.back()) os_ << ",";
	first_.back() = false;
	os_ << "\n" << std::string(first_.size() * 2, ' ');
}

void JsonWriter::close(char c) {
	bool empty = first_.back();
	first_.pop_back();
	if (!empty) os_ << "\n" << std::string(first_.size() * 2, ' ');
	os_ << c;
	if (first_.empty()) os_ << "\n";
}

JsonWriter& JsonWriter::beginObject() { before(); os_ << "{"; first_.push_back(true); return *this; }
JsonWriter& JsonWriter::endObject()   { close('}'); return *this; }
JsonWriter& JsonWriter::beginArray()  { before(); os_ << "["; first_.push_back(true); return *this; }
JsonWriter& JsonWriter::endArray()    { close(']'); return *this; }

JsonWriter& JsonWriter::key(const std::string& k) {
	before();
	os_ << "\"" << jsonEscape(k) << "\": ";
	afterKey_ = true;
	return *this;
}

JsonWriter& JsonWriter::value(const std::string& s) {
	before();
	os_ << "\"" << jsonEscape(s) << "\"";
	return *this;
}
JsonWriter& JsonWriter::value(const char* s) { return value(std::string(s ? s : "")); }
JsonWriter& JsonWriter::value(bool b)        { before(); os_ << (b ? "true" : "false"); return *this; }
JsonWriter& JsonWriter::value(int64_t n)     { before(); os_ << n; return *this; }
JsonWriter& JsonWriter::null()               { before(); os_ << "null"; return *this; }

JsonWriter& JsonWriter::value(double d, int decimals) {
	if (!std::isfinite(d)) return null();
	char buf[64];
	std::snprintf(buf, sizeof(buf), "%.*f", decimals, d);
	before();
	os_ << buf;
	return *this;
}

JsonWriter& JsonWriter::value(const StunAddress& a) {
	if (!a.valid) return null();
	beginObject();
	key("ip").value(a.ip);
	key("port").value(static_cast<int>(a.port));
	return endObject();
}
