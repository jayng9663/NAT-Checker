#include "test.hpp"

#include "address.hpp"
#include "nat_detector.hpp"

#include <netinet/in.h>

TEST(address_str) {
	CHECK_EQ(StunAddress("192.0.2.1", 3478).str(), std::string("192.0.2.1:3478"));
	CHECK_EQ(StunAddress("2001:db8::1", 3478).str(), std::string("[2001:db8::1]:3478"));
	CHECK_EQ(StunAddress().str(), std::string("(none)"));
}

TEST(address_sockaddr_roundtrip) {
	for (const char* ip : {"192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"}) {
		StunAddress a(ip, 40000);
		sockaddr_storage ss;
		socklen_t len;
		CHECK(toSockaddr(a, ss, len));
		CHECK_EQ(fromSockaddr(reinterpret_cast<sockaddr*>(&ss)).str(), a.str());
	}
	sockaddr_storage ss;
	socklen_t len;
	CHECK(!toSockaddr(StunAddress("not-an-ip", 1), ss, len));
	CHECK(!toSockaddr(StunAddress(), ss, len));
}

TEST(address_parse_port) {
	uint16_t p = 0;
	CHECK(parsePort("1", p) && p == 1);
	CHECK(parsePort("65535", p) && p == 65535);
	CHECK(!parsePort("0", p));
	CHECK(!parsePort("65536", p));
	CHECK(!parsePort("12a", p));
	CHECK(!parsePort("", p));
	CHECK(!parsePort("-1", p));
}

TEST(address_split_host_port) {
	std::string h;
	uint16_t p = 3478;
	CHECK(splitHostPort("stun.example.com", h, p));
	CHECK_EQ(h, std::string("stun.example.com")); CHECK_EQ(p, 3478);
	CHECK(splitHostPort("stun.example.com:19302", h, p));
	CHECK_EQ(h, std::string("stun.example.com")); CHECK_EQ(p, 19302);
	p = 3478;
	CHECK(splitHostPort("2001:db8::1", h, p));
	CHECK_EQ(h, std::string("2001:db8::1")); CHECK_EQ(p, 3478);
	CHECK(splitHostPort("[2001:db8::1]:5000", h, p));
	CHECK_EQ(h, std::string("2001:db8::1")); CHECK_EQ(p, 5000);
	CHECK(!splitHostPort("host:", h, p));
	CHECK(!splitHostPort("host:99999", h, p));
	CHECK(!splitHostPort("[::1", h, p));
	CHECK(!splitHostPort("[::1]x", h, p));
	CHECK(!splitHostPort(":80", h, p));
}

TEST(nat_type_ids_roundtrip) {
	for (NatType t : {NatType::Unknown, NatType::UdpBlocked, NatType::OpenInternet,
	                  NatType::SymmetricUdpFirewall, NatType::FullCone,
	                  NatType::RestrictedCone, NatType::PortRestrictedCone,
	                  NatType::Symmetric}) {
		NatType back;
		CHECK(natTypeFromId(natTypeId(t), back));
		CHECK(back == t);
	}
	NatType x;
	CHECK(!natTypeFromId("nope", x));
}
