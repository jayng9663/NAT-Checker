#include "stun.hpp"
#include "crc32.hpp"

#include <cstring>
#include <random>

#include <arpa/inet.h>
#include <netinet/in.h>

// STUN Message Builder

StunMessage::StunMessage(uint16_t msgType, const uint8_t txId[12]) {
	data.resize(20, 0);
	// Message Type
	data[0] = (msgType >> 8) & 0xFF;
	data[1] =  msgType       & 0xFF;
	// Magic Cookie
	data[4] = 0x21; data[5] = 0x12;
	data[6] = 0xA4; data[7] = 0x42;
	// Transaction ID (12 bytes)
	std::memcpy(data.data() + 8, txId, 12);
}

void StunMessage::addChangeRequest(uint32_t flags) {
	uint16_t attrType = htons(STUN_ATTR_CHANGE_REQUEST);
	uint16_t attrLen  = htons(4);
	uint32_t val      = htonl(flags);
	auto pos = data.size();
	data.resize(pos + 8);
	std::memcpy(data.data() + pos,     &attrType, 2);
	std::memcpy(data.data() + pos + 2, &attrLen,  2);
	std::memcpy(data.data() + pos + 4, &val,      4);
	// Update message length field
	uint16_t bodyLen = htons(static_cast<uint16_t>(data.size() - 20));
	std::memcpy(data.data() + 2, &bodyLen, 2);
}

// RFC 5389 §15.5 — FINGERPRINT must be the last attribute. The length field is
// updated to include the fingerprint attribute BEFORE the CRC32 is computed.
void StunMessage::addFingerprint() {
	uint16_t bodyLen = htons(static_cast<uint16_t>(data.size() - 20 + 8));
	std::memcpy(data.data() + 2, &bodyLen, 2);
	uint32_t fp = htonl(crc32(data.data(), data.size()) ^ FINGERPRINT_XOR);
	uint16_t attrType = htons(STUN_ATTR_FINGERPRINT);
	uint16_t attrLen  = htons(4);
	auto pos = data.size();
	data.resize(pos + 8);
	std::memcpy(data.data() + pos,     &attrType, 2);
	std::memcpy(data.data() + pos + 2, &attrLen,  2);
	std::memcpy(data.data() + pos + 4, &fp,       4);
}

// Transaction IDs

static std::mt19937 rng{std::random_device{}()};

void makeTxId(uint8_t* txId) {
	// uint8_t is not a permitted distribution type per [rand.req.genl]; use unsigned.
	std::uniform_int_distribution<unsigned> dist(0, 255);
	for (int i = 0; i < 12; ++i) txId[i] = static_cast<uint8_t>(dist(rng));
}

// STUN Parser

// Decode a (XOR-)MAPPED-ADDRESS style attribute value (RFC 5389 §15.1/15.2):
//   1 byte reserved | 1 byte family (0x01 IPv4, 0x02 IPv6) | 2 bytes port |
//   4 or 16 bytes address.
// XOR-MAPPED-ADDRESS XORs the port with the top 16 bits of the magic cookie and
// the address with the magic cookie (IPv4) or cookie || transaction ID (IPv6).
// `header` is the start of the STUN message (bytes 4..19 hold cookie + txId).
static StunAddress parseAddress(const uint8_t* attr, uint16_t len, bool xorMapped,
		const uint8_t* header) {
	if (len < 4) return {};
	const uint8_t family = attr[1];
	const size_t  alen   = family == 0x01 ? 4 : family == 0x02 ? 16 : 0;
	if (alen == 0 || len < 4 + alen) return {};

	uint16_t port = static_cast<uint16_t>((attr[2] << 8) | attr[3]);
	uint8_t  ip[16];
	std::memcpy(ip, attr + 4, alen);
	if (xorMapped) {
		port ^= static_cast<uint16_t>(STUN_MAGIC_COOKIE >> 16);
		for (size_t i = 0; i < alen; ++i) ip[i] ^= header[4 + i]; // cookie (+ txId)
	}

	char text[INET6_ADDRSTRLEN] = {};
	inet_ntop(family == 0x01 ? AF_INET : AF_INET6, ip, text, sizeof(text));
	return StunAddress(text, port);
}

StunResponse parseResponse(const uint8_t* buf, ssize_t len, const uint8_t* expectedTxId) {
	StunResponse resp;
	if (len < 20) return resp;

	uint16_t msgType;
	std::memcpy(&msgType, buf, 2);
	msgType = ntohs(msgType);

	if (msgType != STUN_BINDING_RESPONSE) return resp;

	// Verify transaction ID
	if (std::memcmp(buf + 8, expectedTxId, 12) != 0) return resp;

	uint16_t bodyLen;
	std::memcpy(&bodyLen, buf + 2, 2);
	bodyLen = ntohs(bodyLen);

	// Never trust the header's length over the datagram's: a truncated or
	// hostile packet would otherwise make the loop below read past `buf`.
	// STUN bodies are always a multiple of 4 bytes (RFC 5389 §6).
	if (static_cast<size_t>(len) < 20u + bodyLen || (bodyLen & 3) != 0) return resp;

	const uint8_t* ptr = buf + 20;
	const uint8_t* end = buf + 20 + bodyLen;

	resp.received = true;

	while (ptr + 4 <= end) {
		uint16_t attrType, attrLen;
		std::memcpy(&attrType, ptr,     2); attrType = ntohs(attrType);
		std::memcpy(&attrLen,  ptr + 2, 2); attrLen  = ntohs(attrLen);
		ptr += 4;

		if (ptr + attrLen > end) break;

		switch (attrType) {
			case STUN_ATTR_MAPPED_ADDRESS:
				resp.mappedAddress = parseAddress(ptr, attrLen, false, buf);
				break;
			case STUN_ATTR_XOR_MAPPED_ADDRESS:
				resp.mappedAddress = parseAddress(ptr, attrLen, true, buf);
				break;
			case STUN_ATTR_CHANGED_ADDRESS:
				resp.changedAddress = parseAddress(ptr, attrLen, false, buf);
				break;
			case STUN_ATTR_SOURCE_ADDRESS:
				resp.sourceAddress = parseAddress(ptr, attrLen, false, buf);
				break;
			// RFC 5780
			case STUN_ATTR_RESPONSE_ORIGIN:
				resp.responseOrigin = parseAddress(ptr, attrLen, false, buf);
				break;
			case STUN_ATTR_OTHER_ADDRESS:
				resp.otherAddress = parseAddress(ptr, attrLen, false, buf);
				break;
			// RFC 5389
			case STUN_ATTR_SOFTWARE:
				if (attrLen > 0)
					resp.software.assign(reinterpret_cast<const char*>(ptr), attrLen);
				break;
			case STUN_ATTR_FINGERPRINT: {
				if (attrLen >= 4) {
					uint32_t got; std::memcpy(&got, ptr, 4);
					got = ntohl(got);
					// CRC32 covers message bytes up to (not including) this attribute
					size_t fpStart = static_cast<size_t>(ptr - buf) - 4;
					resp.fingerprintOk = (crc32(buf, fpStart) ^ FINGERPRINT_XOR) == got;
				}
				break;
			}
			default:
				break;
		}

		// Attributes are padded to 4-byte boundary
		uint16_t padded = (attrLen + 3) & ~3;
		ptr += padded;
	}

	return resp;
}
