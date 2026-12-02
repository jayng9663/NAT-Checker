#include "address.hpp"

#include <cstring>

#include <arpa/inet.h>
#include <netinet/in.h>

std::string StunAddress::str() const {
	if (!valid) return "(none)";
	if (isV6()) return "[" + ip + "]:" + std::to_string(port);
	return ip + ":" + std::to_string(port);
}

bool toSockaddr(const StunAddress& a, sockaddr_storage& ss, socklen_t& len) {
	std::memset(&ss, 0, sizeof(ss));
	if (!a.valid) return false;
	if (a.isV6()) {
		auto* s6 = reinterpret_cast<sockaddr_in6*>(&ss);
		s6->sin6_family = AF_INET6;
		s6->sin6_port   = htons(a.port);
		if (inet_pton(AF_INET6, a.ip.c_str(), &s6->sin6_addr) != 1) return false;
		len = sizeof(sockaddr_in6);
	} else {
		auto* s4 = reinterpret_cast<sockaddr_in*>(&ss);
		s4->sin_family = AF_INET;
		s4->sin_port   = htons(a.port);
		if (inet_pton(AF_INET, a.ip.c_str(), &s4->sin_addr) != 1) return false;
		len = sizeof(sockaddr_in);
	}
	return true;
}

StunAddress fromSockaddr(const sockaddr* sa) {
	char buf[INET6_ADDRSTRLEN] = {};
	if (sa->sa_family == AF_INET) {
		auto* s4 = reinterpret_cast<const sockaddr_in*>(sa);
		inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof(buf));
		return StunAddress(buf, ntohs(s4->sin_port));
	}
	if (sa->sa_family == AF_INET6) {
		auto* s6 = reinterpret_cast<const sockaddr_in6*>(sa);
		inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf));
		return StunAddress(buf, ntohs(s6->sin6_port));
	}
	return StunAddress{};
}

bool parsePort(const std::string& s, uint16_t& port) {
	if (s.empty() || s.size() > 5) return false;
	unsigned long v = 0;
	for (char c : s) {
		if (c < '0' || c > '9') return false;
		v = v * 10 + static_cast<unsigned long>(c - '0');
	}
	if (v < 1 || v > 65535) return false;
	port = static_cast<uint16_t>(v);
	return true;
}

bool splitHostPort(const std::string& in, std::string& host, uint16_t& port) {
	if (in.empty()) return false;
	if (in[0] == '[') {
		auto close = in.find(']');
		if (close == std::string::npos || close == 1) return false;
		host = in.substr(1, close - 1);
		if (close + 1 == in.size()) return true;
		if (in[close + 1] != ':') return false;
		return parsePort(in.substr(close + 2), port);
	}
	auto colon = in.find(':');
	if (colon == std::string::npos) { host = in; return true; }
	if (in.find(':', colon + 1) != std::string::npos) { host = in; return true; } // bare IPv6
	if (colon == 0) return false;
	host = in.substr(0, colon);
	return parsePort(in.substr(colon + 1), port);
}
