// Transport address (IP + port) shared by the STUN, socket and peer layers.
#pragma once

#include <cstdint>
#include <string>

#include <sys/socket.h>

// A numeric IPv4 or IPv6 address and UDP port. `ip` is always in numeric
// form ("192.0.2.1", "2001:db8::1"), never a hostname.
struct StunAddress {
	std::string ip;
	uint16_t    port  = 0;
	bool        valid = false;

	StunAddress() = default;
	StunAddress(std::string ip_, uint16_t port_)
		: ip(std::move(ip_)), port(port_), valid(true) {}

	bool isV6() const { return ip.find(':') != std::string::npos; }

	// "192.0.2.1:3478" or "[2001:db8::1]:3478"; "(none)" when invalid.
	std::string str() const;

	bool operator==(const StunAddress& o) const {
		return valid == o.valid && ip == o.ip && port == o.port;
	}
	bool operator!=(const StunAddress& o) const { return !(*this == o); }
};

// Convert between StunAddress and the sockets API. toSockaddr fails (returns
// false) on an invalid or non-numeric address.
bool        toSockaddr(const StunAddress& a, sockaddr_storage& ss, socklen_t& len);
StunAddress fromSockaddr(const sockaddr* sa);

// Strict decimal port parser: "1".."65535", nothing else.
bool parsePort(const std::string& s, uint16_t& port);

// Split "host", "host:port", "[v6]" or "[v6]:port". A bare IPv6 literal
// ("2001:db8::1") is taken as a host without a port. `port` is left untouched
// when the input has none. Returns false on a malformed port or bracket.
bool splitHostPort(const std::string& in, std::string& host, uint16_t& port);
