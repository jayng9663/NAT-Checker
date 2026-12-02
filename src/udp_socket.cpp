#include "udp_socket.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <future>
#include <stdexcept>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

UdpSocket::UdpSocket(int family) : family_(family) {
	fd_ = ::socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd_ < 0)
		throw std::runtime_error(std::string("socket() failed: ") + std::strerror(errno));
	if (family == AF_INET6) {
		int on = 1;
		::setsockopt(fd_, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
	}
}

UdpSocket::~UdpSocket() {
	if (fd_ >= 0) ::close(fd_);
}

void UdpSocket::bind(uint16_t port) {
	sockaddr_storage ss{};
	socklen_t len;
	if (family_ == AF_INET6) {
		auto* s6 = reinterpret_cast<sockaddr_in6*>(&ss);
		s6->sin6_family = AF_INET6;
		s6->sin6_addr   = in6addr_any;
		s6->sin6_port   = htons(port);
		len = sizeof(sockaddr_in6);
	} else {
		auto* s4 = reinterpret_cast<sockaddr_in*>(&ss);
		s4->sin_family      = AF_INET;
		s4->sin_addr.s_addr = htonl(INADDR_ANY);
		s4->sin_port        = htons(port);
		len = sizeof(sockaddr_in);
	}
	if (::bind(fd_, reinterpret_cast<sockaddr*>(&ss), len) < 0)
		throw std::runtime_error("bind() to port " + std::to_string(port) +
				" failed: " + std::strerror(errno));
}

uint16_t UdpSocket::localPort() const {
	sockaddr_storage ss{};
	socklen_t len = sizeof(ss);
	if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&ss), &len) < 0) return 0;
	return fromSockaddr(reinterpret_cast<sockaddr*>(&ss)).port;
}

bool UdpSocket::sendTo(const uint8_t* data, size_t len, const StunAddress& to) {
	sockaddr_storage ss;
	socklen_t slen;
	if (!toSockaddr(to, ss, slen) || ss.ss_family != family_) return false;
	ssize_t n;
	do {
		n = ::sendto(fd_, data, len, 0, reinterpret_cast<sockaddr*>(&ss), slen);
	} while (n < 0 && errno == EINTR);
	return n == static_cast<ssize_t>(len);
}

ssize_t UdpSocket::recvFrom(uint8_t* buf, size_t bufLen, int timeoutMs, StunAddress& from) {
	using clock = std::chrono::steady_clock;
	auto deadline = clock::now() + std::chrono::milliseconds(timeoutMs < 0 ? 0 : timeoutMs);
	for (;;) {
		auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
				deadline - clock::now()).count();
		if (left < 0) left = 0;
		pollfd pfd{fd_, POLLIN, 0};
		int r = ::poll(&pfd, 1, static_cast<int>(left));
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) return -1;

		sockaddr_storage ss{};
		socklen_t slen = sizeof(ss);
		ssize_t n = ::recvfrom(fd_, buf, bufLen, 0, reinterpret_cast<sockaddr*>(&ss), &slen);
		if (n < 0) {
			// ICMP errors surface here as ECONNREFUSED etc.; keep waiting.
			if (errno == EINTR || errno == ECONNREFUSED || errno == EAGAIN) {
				if (clock::now() >= deadline) return -1;
				continue;
			}
			return -1;
		}
		from = fromSockaddr(reinterpret_cast<sockaddr*>(&ss));
		return n;
	}
}

std::string resolveHost(const std::string& host, int family) {
	addrinfo hints{};
	hints.ai_family   = family;
	hints.ai_socktype = SOCK_DGRAM;
	addrinfo* ai = nullptr;
	if (::getaddrinfo(host.c_str(), nullptr, &hints, &ai) != 0 || !ai) return "";
	std::string ip = fromSockaddr(ai->ai_addr).ip;
	::freeaddrinfo(ai);
	return ip;
}

std::vector<std::string> resolveHosts(const std::vector<std::string>& hosts, int family) {
	std::vector<std::future<std::string>> jobs;
	jobs.reserve(hosts.size());
	for (const auto& h : hosts)
		jobs.push_back(std::async(std::launch::async, resolveHost, h, family));
	std::vector<std::string> out;
	out.reserve(hosts.size());
	for (auto& j : jobs) out.push_back(j.get());
	return out;
}

StunAddress localOutboundAddr(int family, uint16_t port) {
	// Well-known public resolvers; connect() on UDP only picks a route.
	StunAddress probe = family == AF_INET6
		? StunAddress("2001:4860:4860::8888", 53)
		: StunAddress("8.8.8.8", 53);

	int fd = ::socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) return {};
	StunAddress out;
	sockaddr_storage ss;
	socklen_t slen;
	if (toSockaddr(probe, ss, slen) &&
		::connect(fd, reinterpret_cast<sockaddr*>(&ss), slen) == 0) {
		sockaddr_storage local{};
		socklen_t llen = sizeof(local);
		if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &llen) == 0) {
			StunAddress a = fromSockaddr(reinterpret_cast<sockaddr*>(&local));
			if (a.valid && a.ip != "0.0.0.0" && a.ip != "::") {
				a.port = port;
				out = a;
			}
		}
	}
	::close(fd);
	return out;
}
