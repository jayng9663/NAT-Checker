// RAII UDP socket (IPv4 or IPv6) plus name resolution helpers.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <sys/types.h>

#include "address.hpp"

class UdpSocket {
public:
	// AF_INET or AF_INET6 (an IPv6 socket is IPv6-only, never dual-stack).
	explicit UdpSocket(int family);
	~UdpSocket();

	UdpSocket(const UdpSocket&)            = delete;
	UdpSocket& operator=(const UdpSocket&) = delete;

	// Bind to `port` (0 = ephemeral) on all interfaces. Throws on failure.
	void bind(uint16_t port = 0);

	int      family() const { return family_; }
	int      fd() const { return fd_; }
	uint16_t localPort() const;

	// Send one datagram to a numeric address. Returns true on a full send.
	bool sendTo(const uint8_t* data, size_t len, const StunAddress& to);
	bool sendTo(const std::vector<uint8_t>& d, const StunAddress& to) {
		return sendTo(d.data(), d.size(), to);
	}

	// Wait up to `timeoutMs` for one datagram. Returns its size and sender, or
	// -1 on timeout or error. Interrupted waits (EINTR) are resumed.
	ssize_t recvFrom(uint8_t* buf, size_t bufLen, int timeoutMs, StunAddress& from);

private:
	int fd_     = -1;
	int family_ = 0;
};

// Resolve a hostname or numeric address to its first address of `family`
// (AF_INET / AF_INET6). Returns "" on failure.
std::string resolveHost(const std::string& host, int family);

// Resolve many hostnames concurrently (one thread each), preserving order.
std::vector<std::string> resolveHosts(const std::vector<std::string>& hosts, int family);

// The local address the OS would use to reach the internet, found with a UDP
// connect() (no packet is sent), paired with `port`. Invalid if offline.
StunAddress localOutboundAddr(int family, uint16_t port);
