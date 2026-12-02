#include "test.hpp"

#include "crc32.hpp"

#include <cstdint>
#include <cstring>

TEST(crc32_check_value) {
	// The standard CRC-32/ISO-HDLC check value.
	const char* s = "123456789";
	CHECK_EQ(crc32(reinterpret_cast<const uint8_t*>(s), std::strlen(s)), 0xCBF43926u);
}

TEST(crc32_empty) {
	CHECK_EQ(crc32(nullptr, 0), 0u);
}
