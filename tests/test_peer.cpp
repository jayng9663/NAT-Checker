#include "test.hpp"

#include "peer_proto.hpp"

#include <algorithm>
#include <random>

namespace {

PeerInfo sampleV4() {
	PeerInfo p;
	p.family           = AF_INET;
	p.natType          = NatType::PortRestrictedCone;
	p.symmetricMapping = false;
	p.token            = 0xDEADBEEF;
	p.publicAddr       = StunAddress("203.0.113.5", 40122);
	p.localAddr        = StunAddress("192.168.1.20", 40122);
	return p;
}

bool sameInfo(const PeerInfo& a, const PeerInfo& b) {
	return a.family == b.family && a.natType == b.natType &&
		a.symmetricMapping == b.symmetricMapping && a.token == b.token &&
		a.publicAddr == b.publicAddr && a.localAddr == b.localAddr &&
		a.portDelta == b.portDelta;
}

} // namespace

TEST(peer_code_roundtrip_v4) {
	PeerInfo in = sampleV4();
	std::string code = encodePeerCode(in);
	CHECK(code.rfind("NC1-", 0) == 0);
	PeerInfo out;
	std::string err;
	CHECK(decodePeerCode(code, out, err));
	CHECK(sameInfo(in, out));
}

TEST(peer_code_roundtrip_v6_symmetric_no_local) {
	PeerInfo in;
	in.family           = AF_INET6;
	in.natType          = NatType::Symmetric;
	in.symmetricMapping = true;
	in.token            = 7;
	in.publicAddr       = StunAddress("2001:db8::1234", 65535);
	in.portDelta        = -2;
	PeerInfo out;
	std::string err;
	CHECK(decodePeerCode(encodePeerCode(in), out, err));
	CHECK(sameInfo(in, out));
	CHECK(!out.localAddr.valid);
}

TEST(peer_code_tolerates_formatting) {
	PeerInfo in = sampleV4();
	std::string code = encodePeerCode(in);
	std::string messy = "  Your code  : ";
	for (char c : code) {
		char lc = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
		messy += (c == '-') ? std::string(" ") : std::string(1, lc);
	}
	messy.replace(messy.find("nc1 "), 4, "nc1-"); // the prefix dash is required
	messy += "   \r";
	PeerInfo out;
	std::string err;
	CHECK(decodePeerCode(messy, out, err));
	CHECK(sameInfo(in, out));
}

TEST(peer_code_rejects_typos_and_truncation) {
	std::string code = encodePeerCode(sampleV4());
	PeerInfo out;
	std::string err;

	// Every single-character substitution must be caught.
	const std::string alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
	int accepted = 0, tried = 0;
	for (size_t i = 4; i < code.size(); ++i) {
		if (code[i] == '-') continue;
		for (char c : alphabet) {
			if (c == code[i]) continue;
			std::string bad = code;
			bad[i] = c;
			++tried;
			if (decodePeerCode(bad, out, err)) ++accepted;
		}
	}
	// A 16-bit check lets ~1/65536 through; with the trailing padding bits
	// some last-character changes are also legitimately equivalent.
	CHECK(accepted <= 3);
	CHECK(tried > 500);

	CHECK(!decodePeerCode(code.substr(0, code.size() - 6), out, err));
	CHECK(!decodePeerCode("hello", out, err));
	CHECK(!decodePeerCode("NC1-", out, err));
	CHECK(!err.empty());
}

TEST(peer_code_survives_garbage) {
	std::mt19937 rng(42);
	const std::string chars = "0123456789ABCDEFGHJKMNPQRSTVWXYZ-";
	PeerInfo out;
	std::string err;
	for (int i = 0; i < 3000; ++i) {
		std::string s = "NC1-";
		int n = static_cast<int>(rng() % 80);
		for (int k = 0; k < n; ++k) s += chars[rng() % chars.size()];
		decodePeerCode(s, out, err);
	}
	CHECK(true);
}

TEST(peer_msg_roundtrip) {
	PeerMsg m;
	m.from = 1; m.to = 2; m.flags = kMsgFlagHeard;

	m.type = MsgType::Probe; m.natType = 6; m.seq = 99;
	PeerMsg o;
	auto w = encodeMsg(m);
	CHECK(decodeMsg(w.data(), w.size(), o));
	CHECK(o.type == MsgType::Probe);
	CHECK_EQ(o.natType, 6); CHECK_EQ(o.seq, 99u); CHECK_EQ(o.flags, kMsgFlagHeard);
	CHECK_EQ(o.from, 1u); CHECK_EQ(o.to, 2u);

	m.type = MsgType::Pong; m.seq = 5; m.timeUs = 0x123456789ABCull;
	w = encodeMsg(m);
	CHECK(decodeMsg(w.data(), w.size(), o));
	CHECK(o.type == MsgType::Pong);
	CHECK_EQ(o.timeUs, 0x123456789ABCull);

	m.type = MsgType::Result;
	m.stats.pingsSent = 20; m.stats.pongsReceived = 19; m.stats.pingsReceived = 18;
	m.stats.rttAvgUs = 12345; m.stats.jitterUs = 678;
	w = encodeMsg(m);
	CHECK(decodeMsg(w.data(), w.size(), o));
	CHECK(o.type == MsgType::Result);
	CHECK_EQ(o.stats.pingsReceived, 18u);
	CHECK_EQ(o.stats.jitterUs, 678u);

	// Truncated, wrong magic, unknown type.
	for (size_t n = 0; n < w.size(); ++n) CHECK(!decodeMsg(w.data(), n, o));
	w[0] = 'X';
	CHECK(!decodeMsg(w.data(), w.size(), o));
	w = encodeMsg(m);
	w[5] = 77;
	CHECK(!decodeMsg(w.data(), w.size(), o));
}

TEST(peer_rtt_stats) {
	PeerStats s;
	fillRttStats({10000, 20000, 15000, 15000}, s);
	CHECK_EQ(s.rttMinUs, 10000u);
	CHECK_EQ(s.rttMaxUs, 20000u);
	CHECK_EQ(s.rttAvgUs, 15000u);
	CHECK_EQ(s.jitterUs, 5000u); // (10000 + 5000 + 0) / 3
	fillRttStats({}, s);
	CHECK_EQ(s.rttAvgUs, 0u);
	fillRttStats({42}, s);
	CHECK_EQ(s.jitterUs, 0u);
}

TEST(peer_prediction_matrix) {
	auto with = [](NatType t, bool sym = false) {
		PeerInfo p; p.natType = t; p.symmetricMapping = sym; return p;
	};
	auto v = [&](NatType a, NatType b) { return predictP2P(with(a), with(b)).verdict; };

	CHECK(v(NatType::FullCone, NatType::Symmetric) == P2PVerdict::Easy);
	CHECK(v(NatType::OpenInternet, NatType::PortRestrictedCone) == P2PVerdict::Easy);
	CHECK(v(NatType::PortRestrictedCone, NatType::PortRestrictedCone) == P2PVerdict::Likely);
	CHECK(v(NatType::RestrictedCone, NatType::Symmetric) == P2PVerdict::Likely);
	CHECK(v(NatType::PortRestrictedCone, NatType::Symmetric) == P2PVerdict::Difficult);
	CHECK(v(NatType::Symmetric, NatType::Symmetric) == P2PVerdict::Unlikely);
	CHECK(v(NatType::UdpBlocked, NatType::FullCone) == P2PVerdict::Impossible);
	// Unknown type falls back to the mapping flag.
	CHECK(predictP2P(with(NatType::Unknown, true), with(NatType::Symmetric)).verdict
	      == P2PVerdict::Unlikely);
	CHECK(predictP2P(with(NatType::Unknown, false), with(NatType::Unknown, false)).verdict
	      == P2PVerdict::Likely);
}

TEST(peer_targets) {
	PeerInfo me = sampleV4();
	PeerInfo peer = sampleV4();
	peer.publicAddr = StunAddress("198.51.100.7", 50000);
	peer.localAddr  = StunAddress("192.168.1.30", 50000);

	// Different public IPs: no LAN target, no prediction.
	auto t = buildTargets(me, peer, 16, true);
	CHECK_EQ(t.size(), 1u);
	CHECK_EQ(t[0].addr.str(), std::string("198.51.100.7:50000"));

	// Same public IP: LAN address added (unless disabled).
	peer.publicAddr.ip = me.publicAddr.ip;
	CHECK_EQ(buildTargets(me, peer, 0, true).size(), 2u);
	CHECK_EQ(buildTargets(me, peer, 0, false).size(), 1u);

	// Symmetric peer with delta 2: predicted 50002/50004/50006 plus spray
	// around 50002.
	peer.publicAddr.ip = "198.51.100.7";
	peer.symmetricMapping = true;
	peer.portDelta = 2;
	t = buildTargets(me, peer, 3, true);
	auto has = [&](int port) {
		return std::any_of(t.begin(), t.end(), [&](const PunchTarget& x) {
			return x.addr.port == port; });
	};
	CHECK(has(50000)); CHECK(has(50002)); CHECK(has(50004)); CHECK(has(50006));
	CHECK(has(49999)); CHECK(has(50005)); CHECK(!has(50008));
	// No duplicates.
	for (size_t i = 0; i < t.size(); ++i)
		for (size_t j = i + 1; j < t.size(); ++j)
			CHECK(t[i].addr != t[j].addr);

	// Ports stay in range near the top.
	peer.publicAddr.port = 65534;
	peer.portDelta = 1;
	for (const auto& x : buildTargets(me, peer, 10, true)) CHECK(x.addr.port >= 1);
	CHECK(buildTargets(me, peer, 250, true).size() <= 256u);
}
