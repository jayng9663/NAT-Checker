#include "test.hpp"

#include "group_proto.hpp"
#include "group_room.hpp"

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
	l.pingsExpected       = l.measured ? sent : 0; // both sides sent the same number here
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
		std::vector<uint8_t> b = {'N', 'C', 'P', 'T', 1, static_cast<uint8_t>(5 + rng() % 10)};
		size_t n = rng() % 300;
		for (size_t k = 0; k < n; ++k) b.push_back(static_cast<uint8_t>(rng()));
		decodeGroupMsg(b.data(), b.size(), o);
	}
	CHECK(true);
}

TEST(group_chat_messages) {
	GroupMsg c;
	c.type   = GroupType::Chat;
	c.from   = 1;
	c.to     = 2;
	c.chatId = 9;
	c.text   = "hello, 世界 👋";
	GroupMsg o;
	auto w = encodeGroupMsg(c);
	CHECK(decodeGroupMsg(w.data(), w.size(), o));
	CHECK(o.type == GroupType::Chat);
	CHECK_EQ(o.chatId, 9u);
	CHECK_EQ(o.text, std::string("hello, 世界 👋"));
	for (size_t n = 0; n < w.size(); ++n) CHECK(!decodeGroupMsg(w.data(), n, o));

	c.type = GroupType::ChatAck;
	w = encodeGroupMsg(c);
	CHECK(decodeGroupMsg(w.data(), w.size(), o));
	CHECK(o.type == GroupType::ChatAck);
	CHECK_EQ(o.chatId, 9u);

	// A relayed message carries another, whole.
	GroupMsg rl;
	rl.type        = GroupType::Relay;
	rl.relayTarget = 5;
	c.type = GroupType::Chat;
	c.text = "via the server";
	rl.relayData   = encodeGroupMsg(c);
	w = encodeGroupMsg(rl);
	CHECK(decodeGroupMsg(w.data(), w.size(), o));
	CHECK(o.type == GroupType::Relay);
	CHECK_EQ(o.relayTarget, 5u);
	GroupMsg inner;
	CHECK(decodeGroupMsg(o.relayData.data(), o.relayData.size(), inner));
	CHECK_EQ(inner.text, std::string("via the server"));
	for (size_t n = 0; n < w.size(); ++n) CHECK(!decodeGroupMsg(w.data(), n, o));

	// A forged length past the limit is refused.
	c.type = GroupType::Chat;
	c.text = "x";
	w = encodeGroupMsg(c);
	w[24] = 0x7f; // length high byte
	CHECK(!decodeGroupMsg(w.data(), w.size(), o));
}

TEST(group_chat_text_is_sanitized) {
	// Terminal escapes, other controls and broken UTF-8 never reach the screen.
	CHECK_EQ(sanitizeText("hi\x1b[2J\x07 there\r\n"), std::string("hi[2J there"));
	CHECK_EQ(sanitizeText("a\tb"), std::string("a b"));
	CHECK_EQ(sanitizeText("caf\xc3\xa9"), std::string("caf\xc3\xa9"));   // é
	CHECK_EQ(sanitizeText("\xc2\x9b" "31m"), std::string("31m"));            // C1 CSI
	CHECK_EQ(sanitizeText("\xc0\xafx"), std::string("x"));                // overlong '/'
	CHECK_EQ(sanitizeText("\xed\xa0\x80y"), std::string("y"));           // surrogate
	CHECK_EQ(sanitizeText("\xe4\xb8"), std::string(""));                  // cut off
	std::string longText(500, 'a');
	CHECK_EQ(sanitizeText(longText).size(), kMaxChatText);
	std::string wide;
	for (int i = 0; i < 200; ++i) wide += "世";
	std::string cut = sanitizeText(wide);
	CHECK(cut.size() <= kMaxChatText);
	CHECK_EQ(cut.size() % 3, 0u);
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

	// Several members could relay: the one with the lowest total RTT does.
	{
		std::vector<GroupMember> m4 = m;
		m4.push_back(member(4, "192.0.2.4", "d"));
		std::map<uint32_t, MemberReport> r4 = rep;
		r4[4].member = 4;
		r4[4].links  = {link(1, true, true, 10, 10, 10, 5000), link(3, true, true, 10, 10, 10, 5000)};
		r4[1].links.push_back(link(4, true, true, 10, 10, 10, 5000));
		r4[3].links.push_back(link(4, true, true, 10, 10, 10, 5000));
		auto q = analyzePairs(m4, r4);
		CHECK(!q[1].connected());
		CHECK_EQ(q[1].via, 3);      // d: 5 + 5 ms, not b: 61 + 20.5 ms
		r4[4].links[1].inbound = false;
		r4[3].links.back().outbound = false;
		q = analyzePairs(m4, r4);
		CHECK_EQ(q[1].via, 1);      // d lost its link to c: back to b
	}

	// A missing report: c's view is gone, b's view still shows the path.
	rep.erase(3);
	p = analyzePairs(m, rep);
	CHECK(p[2].missingReport);
	CHECK(p[2].connected());
	CHECK(p[2].measured);          // b's own pings and what b received
	CHECK_EQ(p[2].lossAbPct, -1);  // what reached c is unknown
	CHECK_EQ(p[2].lossBaPct, 0);
}

namespace {

GroupMsg hello(const GroupMember& m) {
	GroupMsg h;
	h.type = GroupType::Hello;
	h.from = m.info.token;
	h.self = m;
	return h;
}

size_t countFor(const std::vector<Outgoing>& out, uint32_t token, GroupType type) {
	size_t n = 0;
	for (const auto& o : out) {
		GroupMsg g;
		if (o.toToken == token && decodeGroupMsg(o.data.data(), o.data.size(), g) && g.type == type) ++n;
	}
	return n;
}

} // namespace

TEST(group_room_join_start_report) {
	GroupMember host = member(1, "203.0.113.5", "host");
	GroupMember b    = member(2, "198.51.100.7", "b");
	GroupMember c    = member(3, "198.51.100.9", "c");
	Room room(77, 1, 1, AF_INET);
	room.addLocal(host, 0);

	auto out = room.onMessage(hello(b), StunAddress("198.51.100.7", 40000), 100);
	CHECK_EQ(countFor(out, 2, GroupType::Welcome), 1u);
	CHECK_EQ(countFor(out, 1, GroupType::Members), 1u); // the host hears about b
	for (const auto& o : out)
		if (o.toToken == 1) CHECK(!o.to.valid);        // local delivery
		else CHECK_EQ(o.to.str(), std::string("198.51.100.7:40000"));
	room.onMessage(hello(c), StunAddress("198.51.100.9", 40000), 200);
	CHECK_EQ(room.size(), 3u);

	// A repeated hello is just a keepalive; the address may change.
	out = room.onMessage(hello(b), StunAddress("198.51.100.7", 40001), 300);
	CHECK_EQ(room.size(), 3u);
	CHECK_EQ(countFor(out, 2, GroupType::Welcome), 1u);

	// Only the creator can start; afterwards nobody else can join.
	GroupMsg st;
	st.type = GroupType::Start;
	st.from = 2;
	CHECK(room.onMessage(st, StunAddress("198.51.100.7", 40001), 400).empty());
	CHECK(!room.started());
	out = room.start(500);
	CHECK(room.started());
	GroupMsg mm;
	CHECK(decodeGroupMsg(out.back().data.data(), out.back().data.size(), mm));
	CHECK(mm.started);
	CHECK_EQ(mm.members.size(), 3u);
	CHECK_EQ(mm.members[0].name, std::string("host"));
	out = room.onMessage(hello(member(4, "198.51.100.10", "late")), StunAddress("198.51.100.10", 1), 600);
	CHECK_EQ(countFor(out, 4, GroupType::Reject), 1u);

	// A report goes to everyone else; a sender that is behind gets caught up.
	GroupMsg rb;
	rb.type = GroupType::Report;
	rb.from = 2;
	rb.have = 1;
	rb.report.member = 2;
	out = room.onMessage(rb, StunAddress("198.51.100.7", 40001), 700);
	CHECK_EQ(countFor(out, 1, GroupType::Report), 1u);
	CHECK_EQ(countFor(out, 3, GroupType::Report), 1u);
	GroupMsg rc = rb;
	rc.from = rc.report.member = 3;
	out = room.onMessage(rc, StunAddress("198.51.100.9", 40000), 800);
	CHECK_EQ(countFor(out, 3, GroupType::Report), 1u); // b's report, sent back to c
	// Someone else's report under a wrong sender is ignored.
	GroupMsg forged = rb;
	forged.from = 3;
	CHECK(room.onMessage(forged, StunAddress("198.51.100.9", 40000), 900).empty());

	CHECK(!room.allComplete());
	for (uint32_t t : {1u, 2u, 3u}) {
		GroupMsg r;
		r.type = GroupType::Report;
		r.from = r.report.member = t;
		r.have = 3;
		room.onMessage(r, t == 1 ? StunAddress() : StunAddress("198.51.100.9", 40000), 1000);
	}
	CHECK(room.allComplete());
}

TEST(group_room_limits) {
	Room room(1, 99, 1, AF_INET);
	room.addLocal(member(1, "203.0.113.5", "host"), 0);
	for (uint32_t t = 2; t <= kMaxGroup; ++t)
		room.onMessage(hello(member(t, "198.51.100.7", "m")), StunAddress("198.51.100.7", 1), 0);
	CHECK_EQ(room.size(), kMaxGroup);
	auto out = room.onMessage(hello(member(100, "198.51.100.7", "x")), StunAddress("198.51.100.7", 1), 0);
	CHECK_EQ(countFor(out, 100, GroupType::Reject), 1u);

	GroupMember v6 = member(101, "198.51.100.7", "v6");
	v6.info.family     = AF_INET6;
	v6.info.publicAddr = StunAddress("2001:db8::1", 1);
	Room r2(2, 99, 1, AF_INET);
	out = r2.onMessage(hello(v6), StunAddress("2001:db8::1", 1), 0);
	CHECK_EQ(countFor(out, 101, GroupType::Reject), 1u);

	// Members that go quiet are dropped; the host stays.
	Room r3(3, 99, 1, AF_INET);
	r3.addLocal(member(1, "203.0.113.5", "host"), 0);
	r3.onMessage(hello(member(2, "198.51.100.7", "b")), StunAddress("198.51.100.7", 1), 0);
	r3.tick(10000);
	CHECK_EQ(r3.size(), 2u);
	r3.tick(30000);
	CHECK_EQ(r3.size(), 1u);

	// Leaving, and chat relayed between members without a direct path.
	Room r4(4, 99, 1, AF_INET);
	r4.addLocal(member(1, "203.0.113.5", "host"), 0);
	r4.onMessage(hello(member(2, "198.51.100.7", "b")), StunAddress("198.51.100.7", 1), 0);
	r4.onMessage(hello(member(3, "198.51.100.9", "c")), StunAddress("198.51.100.9", 1), 0);
	GroupMsg chat;
	chat.type = GroupType::Chat;
	chat.from = 2;
	chat.to   = 3;
	chat.text = "hi";
	GroupMsg rl;
	rl.type        = GroupType::Relay;
	rl.from        = 2;
	rl.relayTarget = 3;
	rl.relayData   = encodeGroupMsg(chat);
	out = r4.onMessage(rl, StunAddress("198.51.100.7", 1), 10);
	CHECK_EQ(out.size(), 1u);
	CHECK_EQ(out[0].to.str(), std::string("198.51.100.9:1"));
	CHECK(out[0].data == rl.relayData);
	rl.from = 3; // not the inner message's sender
	CHECK(r4.onMessage(rl, StunAddress("198.51.100.9", 1), 10).empty());
	rl.from = 2;
	rl.relayData[5] = static_cast<uint8_t>(GroupType::Hello); // only chat traffic
	CHECK(r4.onMessage(rl, StunAddress("198.51.100.7", 1), 10).empty());

	GroupMsg bye;
	bye.type = GroupType::Bye;
	bye.from = 2;
	out = r4.onMessage(bye, StunAddress("198.51.100.7", 1), 20);
	CHECK_EQ(r4.size(), 2u);
	CHECK_EQ(countFor(out, 3, GroupType::Members), 1u);
}
