#include "peer_proto.hpp"

#include "crc32.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <set>

#include <arpa/inet.h>

namespace {

// ── byte helpers ────────────────────────────────────────────────────────────

void put8(std::vector<uint8_t>& b, uint8_t v) { b.push_back(v); }
void put16(std::vector<uint8_t>& b, uint16_t v) { b.push_back(v >> 8); b.push_back(v & 0xff); }
void put32(std::vector<uint8_t>& b, uint32_t v) { put16(b, v >> 16); put16(b, v & 0xffff); }
void put64(std::vector<uint8_t>& b, uint64_t v) { put32(b, v >> 32); put32(b, v & 0xffffffffu); }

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
};

// ── Crockford base32 ────────────────────────────────────────────────────────

const char kB32[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

std::string base32(const std::vector<uint8_t>& in) {
	std::string out;
	uint32_t acc = 0;
	int bits = 0;
	for (uint8_t b : in) {
		acc = (acc << 8) | b;
		bits += 8;
		while (bits >= 5) {
			out += kB32[(acc >> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	if (bits > 0) out += kB32[(acc << (5 - bits)) & 31];
	return out;
}

int b32val(char c) {
	c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
	if (c == 'O') c = '0';
	if (c == 'I' || c == 'L') c = '1';
	const char* p = std::strchr(kB32, c);
	return (p && c) ? static_cast<int>(p - kB32) : -1;
}

bool unbase32(const std::string& in, std::vector<uint8_t>& out) {
	uint32_t acc = 0;
	int bits = 0;
	for (char c : in) {
		int v = b32val(c);
		if (v < 0) return false;
		acc = (acc << 5) | static_cast<uint32_t>(v);
		bits += 5;
		if (bits >= 8) {
			out.push_back(static_cast<uint8_t>(acc >> (bits - 8)));
			bits -= 8;
		}
	}
	return true; // leftover (<8) bits are padding
}

// ── address <-> bytes ───────────────────────────────────────────────────────

void putAddr(std::vector<uint8_t>& b, const StunAddress& a, int family) {
	uint8_t raw[16] = {};
	inet_pton(family, a.ip.c_str(), raw);
	b.insert(b.end(), raw, raw + (family == AF_INET6 ? 16 : 4));
	put16(b, a.port);
}

StunAddress getAddr(Reader& r, int family) {
	uint8_t raw[16] = {};
	r.bytes(raw, family == AF_INET6 ? 16 : 4);
	uint16_t port = r.u16();
	if (!r.ok) return {};
	char text[INET6_ADDRSTRLEN] = {};
	inet_ntop(family, raw, text, sizeof(text));
	return StunAddress(text, port);
}

constexpr uint8_t kCodeVersion = 1;
constexpr uint8_t kFlagV6      = 0x01;
constexpr uint8_t kFlagSym     = 0x02;
constexpr uint8_t kFlagLocal   = 0x04;

uint16_t check16(const uint8_t* d, size_t n) {
	return static_cast<uint16_t>(crc32(d, n) & 0xffff);
}

} // namespace

// ── Peer code ───────────────────────────────────────────────────────────────

std::string encodePeerCode(const PeerInfo& p) {
	std::vector<uint8_t> b;
	uint8_t flags = 0;
	if (p.family == AF_INET6) flags |= kFlagV6;
	if (p.symmetricMapping)   flags |= kFlagSym;
	if (p.localAddr.valid)    flags |= kFlagLocal;
	put8(b, kCodeVersion);
	put8(b, flags);
	put8(b, static_cast<uint8_t>(p.natType));
	put32(b, p.token);
	putAddr(b, p.publicAddr, p.family);
	if (p.localAddr.valid) putAddr(b, p.localAddr, p.family);
	put16(b, static_cast<uint16_t>(p.portDelta));
	put16(b, check16(b.data(), b.size()));

	std::string body = base32(b);
	std::string out = "NC1";
	for (size_t i = 0; i < body.size(); i += 5)
		out += "-" + body.substr(i, 5);
	return out;
}

bool decodePeerCode(const std::string& text, PeerInfo& out, std::string& err) {
	std::string up;
	for (char c : text) up += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
	auto at = up.find("NC1-");
	if (at == std::string::npos) {
		err = "no peer code found (it starts with NC1-)";
		return false;
	}
	std::string body;
	for (size_t i = at + 4; i < up.size(); ++i) {
		char c = up[i];
		if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
		if (b32val(c) < 0) break; // trailing text
		body += c;
	}
	std::vector<uint8_t> b;
	if (!unbase32(body, b) || b.size() < 3) {
		err = "peer code is too short or has invalid characters";
		return false;
	}

	// The check is over everything before the last two bytes; find the
	// layout first, since the length depends on the flags.
	const uint8_t flags  = b[1];
	const int     family = (flags & kFlagV6) ? AF_INET6 : AF_INET;
	const size_t  alen   = family == AF_INET6 ? 18 : 6;
	const size_t  need   = 3 + 4 + alen + ((flags & kFlagLocal) ? alen : 0) + 2 + 2;
	if (b[0] != kCodeVersion) {
		err = "not a valid peer code — check for typos (or both sides may need "
			"the same nat_check version)";
		return false;
	}
	if (b.size() < need) {
		err = "peer code is incomplete — was it cut off when copying?";
		return false;
	}
	b.resize(need); // drop base32 padding bits
	uint16_t want = static_cast<uint16_t>((b[need - 2] << 8) | b[need - 1]);
	if (check16(b.data(), need - 2) != want) {
		err = "peer code checksum mismatch — check for typos";
		return false;
	}

	Reader r{b.data() + 2, need - 2};
	PeerInfo p;
	p.family           = family;
	p.symmetricMapping = (flags & kFlagSym) != 0;
	uint8_t nt = r.u8();
	if (nt > static_cast<uint8_t>(NatType::Symmetric)) {
		err = "peer code has an unknown NAT type";
		return false;
	}
	p.natType    = static_cast<NatType>(nt);
	p.token      = r.u32();
	p.publicAddr = getAddr(r, family);
	if (flags & kFlagLocal) p.localAddr = getAddr(r, family);
	p.portDelta  = static_cast<int16_t>(r.u16());
	if (!r.ok || !p.publicAddr.valid || p.publicAddr.port == 0) {
		err = "peer code is malformed";
		return false;
	}
	out = p;
	return true;
}

// ── Wire messages ───────────────────────────────────────────────────────────

namespace {
constexpr uint8_t kMagic[4]  = {'N', 'C', 'P', 'T'};
constexpr uint8_t kMsgVersion = 1;
}

std::vector<uint8_t> encodeMsg(const PeerMsg& m) {
	std::vector<uint8_t> b(kMagic, kMagic + 4);
	put8(b, kMsgVersion);
	put8(b, static_cast<uint8_t>(m.type));
	put8(b, m.flags);
	put8(b, 0);
	put32(b, m.from);
	put32(b, m.to);
	switch (m.type) {
		case MsgType::Probe:
			put8(b, m.natType);
			put32(b, m.seq);
			break;
		case MsgType::Ping:
		case MsgType::Pong:
			put32(b, m.seq);
			put64(b, m.timeUs);
			break;
		case MsgType::Result:
			put32(b, m.stats.pingsSent);
			put32(b, m.stats.pongsReceived);
			put32(b, m.stats.pingsReceived);
			put32(b, m.stats.rttMinUs);
			put32(b, m.stats.rttAvgUs);
			put32(b, m.stats.rttMaxUs);
			put32(b, m.stats.jitterUs);
			break;
	}
	return b;
}

bool decodeMsg(const uint8_t* buf, size_t len, PeerMsg& out) {
	if (len < 16 || std::memcmp(buf, kMagic, 4) != 0 || buf[4] != kMsgVersion) return false;
	Reader r{buf + 5, len - 5};
	PeerMsg m;
	uint8_t type = r.u8();
	m.flags = r.u8();
	r.u8();
	m.from = r.u32();
	m.to   = r.u32();
	switch (type) {
		case 1:
			m.type    = MsgType::Probe;
			m.natType = r.u8();
			m.seq     = r.u32();
			break;
		case 2:
		case 3:
			m.type   = type == 2 ? MsgType::Ping : MsgType::Pong;
			m.seq    = r.u32();
			m.timeUs = r.u64();
			break;
		case 4:
			m.type                = MsgType::Result;
			m.stats.pingsSent     = r.u32();
			m.stats.pongsReceived = r.u32();
			m.stats.pingsReceived = r.u32();
			m.stats.rttMinUs      = r.u32();
			m.stats.rttAvgUs      = r.u32();
			m.stats.rttMaxUs      = r.u32();
			m.stats.jitterUs      = r.u32();
			break;
		default:
			return false;
	}
	if (!r.ok) return false;
	out = m;
	return true;
}

void fillRttStats(const std::vector<uint32_t>& rtt, PeerStats& s) {
	s.rttMinUs = s.rttAvgUs = s.rttMaxUs = s.jitterUs = 0;
	if (rtt.empty()) return;
	uint64_t sum = 0, jsum = 0;
	s.rttMinUs = rtt[0];
	for (size_t i = 0; i < rtt.size(); ++i) {
		s.rttMinUs = std::min(s.rttMinUs, rtt[i]);
		s.rttMaxUs = std::max(s.rttMaxUs, rtt[i]);
		sum += rtt[i];
		if (i > 0) jsum += rtt[i] > rtt[i - 1] ? rtt[i] - rtt[i - 1] : rtt[i - 1] - rtt[i];
	}
	s.rttAvgUs = static_cast<uint32_t>(sum / rtt.size());
	if (rtt.size() > 1) s.jitterUs = static_cast<uint32_t>(jsum / (rtt.size() - 1));
}

// ── Planning ────────────────────────────────────────────────────────────────

const char* p2pVerdictId(P2PVerdict v) {
	switch (v) {
		case P2PVerdict::Easy:       return "easy";
		case P2PVerdict::Likely:     return "likely";
		case P2PVerdict::Difficult:  return "difficult";
		case P2PVerdict::Unlikely:   return "unlikely";
		case P2PVerdict::Impossible: return "impossible";
	}
	return "likely";
}

const char* p2pVerdictName(P2PVerdict v) {
	switch (v) {
		case P2PVerdict::Easy:       return "Easy";
		case P2PVerdict::Likely:     return "Likely";
		case P2PVerdict::Difficult:  return "Difficult";
		case P2PVerdict::Unlikely:   return "Unlikely";
		case P2PVerdict::Impossible: return "Impossible";
	}
	return "Likely";
}

namespace {

NatType effectiveType(const PeerInfo& p) {
	if (p.natType != NatType::Unknown) return p.natType;
	return p.symmetricMapping ? NatType::Symmetric : NatType::PortRestrictedCone;
}

// 0 open, 1 address-restricted, 2 port-restricted, 3 symmetric, 4 blocked
int rank(NatType t) {
	switch (t) {
		case NatType::OpenInternet:
		case NatType::FullCone:             return 0;
		case NatType::RestrictedCone:       return 1;
		case NatType::PortRestrictedCone:
		case NatType::SymmetricUdpFirewall: return 2;
		case NatType::Symmetric:            return 3;
		case NatType::UdpBlocked:           return 4;
		default:                            return 2;
	}
}

} // namespace

P2PPrediction predictP2P(const PeerInfo& a, const PeerInfo& b) {
	int ra = rank(effectiveType(a)), rb = rank(effectiveType(b));
	int lo = std::min(ra, rb), hi = std::max(ra, rb);
	if (hi == 4)
		return {P2PVerdict::Impossible, "UDP is blocked on one side"};
	if (lo == 0)
		return {P2PVerdict::Easy, "one side accepts inbound packets from anyone"};
	if (hi <= 2)
		return {P2PVerdict::Likely, "both sides keep one mapping per socket; "
		                            "simultaneous hole punching should work"};
	if (lo == 1)
		return {P2PVerdict::Likely, "the Restricted side only checks the IP, so the "
		                            "Symmetric side's unpredictable port does not matter"};
	if (lo == 2)
		return {P2PVerdict::Difficult, "the Port Restricted side must guess the Symmetric "
		                               "side's next port; works only if it is predictable"};
	return {P2PVerdict::Unlikely, "both sides are Symmetric; a relay (TURN) is usually needed"};
}

std::vector<PunchTarget> buildTargets(const PeerInfo& me, const PeerInfo& peer,
		int spray, bool allowLan) {
	static constexpr size_t kMax = 256;
	std::vector<PunchTarget> out;
	std::set<std::string> seen;
	auto add = [&](const StunAddress& a, const char* kind) {
		if (!a.valid || a.port == 0 || out.size() >= kMax) return;
		if (seen.insert(a.str()).second) out.push_back({a, kind});
	};

	add(peer.publicAddr, "public");

	if (allowLan && peer.localAddr.valid && me.publicAddr.valid &&
		peer.publicAddr.ip == me.publicAddr.ip)
		add(peer.localAddr, "lan");

	if (peer.symmetricMapping) {
		const int base  = peer.publicAddr.port;
		const int delta = peer.portDelta != 0 ? peer.portDelta : 1;
		auto addPort = [&](int port, const char* kind) {
			if (port >= 1 && port <= 65535)
				add(StunAddress(peer.publicAddr.ip, static_cast<uint16_t>(port)), kind);
		};
		for (int k = 1; k <= 3; ++k) addPort(base + delta * k, "predicted");
		for (int j = 1; j <= spray; ++j) {
			addPort(base + delta + j, "predicted");
			addPort(base + delta - j, "predicted");
		}
	}
	return out;
}
