// Big-endian byte writers and a bounds-checked reader, shared by the peer and
// group wire formats.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

inline void put8(std::vector<uint8_t>& b, uint8_t v) { b.push_back(v); }
inline void put16(std::vector<uint8_t>& b, uint16_t v) {
	b.push_back(static_cast<uint8_t>(v >> 8));
	b.push_back(static_cast<uint8_t>(v & 0xff));
}
inline void put32(std::vector<uint8_t>& b, uint32_t v) {
	put16(b, static_cast<uint16_t>(v >> 16));
	put16(b, static_cast<uint16_t>(v & 0xffff));
}
inline void put64(std::vector<uint8_t>& b, uint64_t v) {
	put32(b, static_cast<uint32_t>(v >> 32));
	put32(b, static_cast<uint32_t>(v & 0xffffffffu));
}

// Reads past the end never touch memory: they return 0 and clear `ok`.
struct Reader {
	const uint8_t* p;
	size_t         left;
	bool           ok = true;

	bool need(size_t n) { if (left < n) ok = false; return ok; }
	uint8_t  u8()  { if (!need(1)) return 0; uint8_t v = p[0]; p += 1; left -= 1; return v; }
	uint16_t u16() { if (!need(2)) return 0; uint16_t v = static_cast<uint16_t>((p[0] << 8) | p[1]); p += 2; left -= 2; return v; }
	uint32_t u32() { uint32_t hi = u16(); return (hi << 16) | u16(); }
	uint64_t u64() { uint64_t hi = u32(); return (hi << 32) | u32(); }
	void bytes(uint8_t* out, size_t n) { if (!need(n)) return; std::memcpy(out, p, n); p += n; left -= n; }
	std::string str(size_t n) {
		if (!need(n)) return {};
		std::string s(reinterpret_cast<const char*>(p), n);
		p += n; left -= n;
		return s;
	}
};
