#include "test.hpp"

#include "group_proto.hpp"

#include <random>

namespace {

GroupMember member(uint32_t token, const char* ip, const char* name,
		NatType t = NatType::PortRestrictedCone) {
	GroupMember m;
	m.info.family     = AF_INET;
	m.info.natType    = t;
	m.info.token      = token;
	m.info.publicAddr = StunAddress(ip, 40000);
	m.name            = name;
	return m;
}

LinkReport link(uint32_t peer, bool in, bool out, uint32_t sent, uint32_t pongs,
		uint32_t gotPings, uint32_t rttUs) {
	LinkReport l;
	l.peer     = peer;
	l.inbound  = in;
	l.outbound = out;
	l.measured = in && out;
	l.path     = in ? PathKind::Public : PathKind::None;
	l.stats.pingsSent     = sent;
	l.stats.pongsReceived = pongs;
	l.stats.pingsReceived = gotPings;
	l.stats.rttAvgUs      = rttUs;
	return l;
}

} // namespace

TEST(group_msg_roundtrip) {
	GroupMsg h;
	h.type  = GroupType::Hello;
	h.flags = kHelloCreate;
	h.from  = 11;
	h.room  = 0x1234567;
	h.self  = member(11, "203.0.113.5", "laptop");
	h.self.info.localAddr = StunAddress("192.168.1.20", 40000);
	GroupMsg o;
	auto w = encodeGroupMsg(h);
	CHECK(decodeGroupMsg(w.data(), w.size(), o));
	CHECK(o.type == GroupType::Hello);
	CHECK_EQ(o.flags, kHelloCreate);
	CHECK_EQ(o.room, 0x1234567u);
	CHECK_EQ(o.self.name, std::string("laptop"));
	CHECK_EQ(o.self.info.token, 11u);
	CHECK_EQ(o.self.info.localAddr.str(), std::string("192.168.1.20:40000"));

	GroupMsg mm;
	mm.type    = GroupType::Members;
	mm.started = true;
	for (uint32_t i = 1; i <= kMaxGroup; ++i)
		mm.members.push_back(member(i, "198.51.100.7", "member-with-long-name"));
	mm.members[3].info.family     = AF_INET6;
	mm.members[3].info.publicAddr = StunAddress("2001:db8::1", 1);
	w = encodeGroupMsg(mm);
	CHECK(w.size() < 1200);
	CHECK(decodeGroupMsg(w.data(), w.size(), o));
	CHECK(o.started);
	CHECK_EQ(o.members.size(), kMaxGroup);
	CHECK_EQ(o.members[3].info.publicAddr.str(), std::string("[2001:db8::1]:1"));
	CHECK_EQ(o.members[0].name.size(), kMaxNameLen);

	GroupMsg r;
	r.type          = GroupType::Report;
	r.have          = 3;
	r.report.member = 42;
	r.report.links.push_back(link(7, true, true, 20, 19, 18, 61800));
	r.report.links.push_back(link(8, false, false, 0, 0, 0, 0));
	r.report.links[1].connectMs = -1;
	w = encodeGroupMsg(r);
	CHECK(decodeGroupMsg(w.data(), w.size(), o));
	CHECK_EQ(o.have, 3);
	CHECK_EQ(o.report.member, 42u);
	CHECK_EQ(o.report.links.size(), 2u);
	CHECK(o.report.links[0].measured);
	CHECK(o.report.links[0].path == PathKind::Public);
	CHECK_EQ(o.report.links[0].stats.pingsReceived, 18u);
	CHECK_EQ(o.report.links[1].connectMs, -1);
	CHECK(o.report.find(8) != nullptr);
	CHECK(o.report.find(9) == nullptr);

	GroupMsg rj;
	rj.type   = GroupType::Reject;
	rj.reason = RejectReason::Full;
	w = encodeGroupMsg(rj);
	CHECK(decodeGroupMsg(w.data(), w.size(), o));
	CHECK(o.reason == RejectReason::Full);

	// Every truncation is rejected; pair messages are not group messages.
	w = encodeGroupMsg(mm);
	for (size_t n = 0; n < w.size(); ++n) CHECK(!decodeGroupMsg(w.data(), n, o));
	PeerMsg probe;
	auto pw = encodeMsg(probe);
	CHECK(!decodeGroupMsg(pw.data(), pw.size(), o));
	PeerMsg pm;
	CHECK(!decodeMsg(w.data(), w.size(), pm));
}

TEST(group_msg_survives_garbage) {
	std::mt19937 rng(7);
	GroupMsg o;
	for (int i = 0; i < 20000; ++i) {
		std::vector<uint8_t> b = {'N', 'C', 'P', 'T', 1, static_cast<uint8_t>(5 + rng() % 6)};
		size_t n = rng() % 300;
		for (size_t k = 0; k < n; ++k) b.push_back(static_cast<uint8_t>(rng()));
		decodeGroupMsg(b.data(), b.size(), o);
	}
	CHECK(true);
}

TEST(group_names_are_sanitized) {
	CHECK_EQ(sanitizeName("my laptop"), std::string("my_laptop"));
	CHECK_EQ(sanitizeName("\x1b[31mred"), std::string("[31mred"));
	CHECK_EQ(sanitizeName("  x"), std::string("x"));
	CHECK_EQ(sanitizeName(std::string(40, 'a')).size(), kMaxNameLen);
}

TEST(group_room_codes) {
	for (uint32_t room : {1u, 0x3fffffffu, 0x1234567u}) {
		std::string code = encodeRoomCode(room);
		CHECK_EQ(code.size(), 7u);
		CHECK_EQ(code[3], '-');
		uint32_t back = 0;
		CHECK(decodeRoomCode(code, back));
		CHECK_EQ(back, room);
	}
	uint32_t r = 0;
	CHECK(decodeRoomCode("k7q 4m2", r));
	uint32_t r2 = 0;
	CHECK(decodeRoomCode("K7Q-4M2", r2));
	CHECK_EQ(r, r2);
	CHECK(!decodeRoomCode("K7Q-4M", r));
	CHECK(!decodeRoomCode("K7Q-4M22", r));
	CHECK(!decodeRoomCode("K7U-4M2", r));
	CHECK(!decodeRoomCode("000-000", r));
}

TEST(group_pairs_and_relay_hint) {
	std::vector<GroupMember> m = {
		member(1, "203.0.113.5", "a"),
		member(2, "198.51.100.7", "b", NatType::FullCone),
		member(3, "198.51.100.9", "c", NatType::Symmetric),
	};
	std::map<uint32_t, MemberReport> rep;
	rep[1].member = 1;
	rep[1].links  = {link(2, true, true, 20, 20, 19, 60000), link(3, false, false, 0, 0, 0, 0)};
	rep[2].member = 2;
	rep[2].links  = {link(1, true, true, 20, 20, 18, 62000), link(3, true, true, 10, 10, 10, 20000)};
	rep[3].member = 3;
	rep[3].links  = {link(1, false, false, 0, 0, 0, 0), link(2, true, true, 10, 10, 10, 21000)};

	auto p = analyzePairs(m, rep);
	CHECK_EQ(p.size(), 3u);
	// a–b: measured both ways; a→b lost 2 of 20 pings, b→a lost 1.
	CHECK(p[0].a == 0 && p[0].b == 1);
	CHECK(p[0].connected());
	CHECK(p[0].measured);
	CHECK_EQ(p[0].lossAbPct, 10);
	CHECK_EQ(p[0].lossBaPct, 5);
	CHECK_EQ(p[0].rttAbUs, 60000);
	CHECK_EQ(p[0].rttBaUs, 62000);
	CHECK(p[0].prediction.verdict == P2PVerdict::Easy);
	// a–c: no path, but both reach b.
	CHECK(!p[1].connected());
	CHECK_EQ(p[1].via, 1);
	CHECK(p[1].prediction.verdict == P2PVerdict::Difficult);
	// b–c connected.
	CHECK(p[2].connected());
	CHECK_EQ(p[2].via, -1);

	// A missing report: c's view is gone, b's view still shows the path.
	rep.erase(3);
	p = analyzePairs(m, rep);
	CHECK(p[2].missingReport);
	CHECK(p[2].connected());
	CHECK(!p[2].measured);
	CHECK_EQ(p[2].lossAbPct, -1);
}
