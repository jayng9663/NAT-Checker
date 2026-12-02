#include "group.hpp"

#include "colors.hpp"
#include "group_room.hpp"
#include "json.hpp"
#include "output.hpp"
#include "udp_socket.hpp"

#include <algorithm>
#include <cctype>
#include <csignal>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>

#include <poll.h>
#include <unistd.h>

namespace {

uint64_t msNow() { return nowUs() / 1000; }

std::string label(size_t i) { return std::string(1, static_cast<char>('A' + i)); }

std::string fmtMs(int64_t us) {
	std::ostringstream os;
	os << std::fixed << std::setprecision(1) << us / 1000.0 << " ms";
	return os.str();
}

std::string defaultName() {
	char buf[256] = {};
	if (gethostname(buf, sizeof(buf) - 1) != 0) return "member";
	std::string h(buf);
	h = h.substr(0, h.find('.'));
	h = sanitizeName(h);
	return h.empty() ? "member" : h;
}

// Pads to `w` columns (left- or right-aligned), counting UTF-8 characters,
// not bytes.
size_t columns(const std::string& s) {
	size_t cols = 0;
	for (unsigned char c : s) cols += (c & 0xC0) != 0x80;
	return cols;
}
std::string pad(const std::string& s, size_t w) {
	size_t c = columns(s);
	return c >= w ? s : s + std::string(w - c, ' ');
}
std::string rpad(const std::string& s, size_t w) {
	size_t c = columns(s);
	return c >= w ? s : std::string(w - c, ' ') + s;
}

std::string natLabel(const PeerInfo& p) {
	if (p.natType != NatType::Unknown) return natTypeName(p.natType);
	return p.symmetricMapping ? "NAT not detected (symmetric mapping)" : "NAT not detected";
}

bool looksLikePeerCode(const std::string& s) {
	std::string up;
	for (char c : s) up += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
	return up.find("NC1-") != std::string::npos;
}

// One direct link to another member.
struct Link {
	GroupMember              peer;
	std::vector<PunchTarget> targets;
	bool        inMembers = false;  // listed by the coordinator
	uint64_t    lastHeardMs = 0;    // any valid packet from it
	bool        gone      = false;  // left the chat (Bye, or silent too long)
	bool        pasted    = false;  // the host pasted this member's code
	uint64_t    createdMs = 0;
	uint64_t    nextProbeMs = 0;
	uint32_t    probeSeq  = 0;

	bool        inbound  = false;
	bool        outbound = false;
	bool        announced = false;
	StunAddress addr;
	PathKind    path = PathKind::None;
	int         connectMs = -1;

	bool        measured = false;
	bool        doneMeasuring = false;
	bool        gotResult = false;
	PeerStats   stats;
	std::set<uint32_t>    pongSeen, pingSeen;
	std::vector<uint32_t> rtts;

	bool both() const { return inbound && outbound; }
};

class Group {
public:
	Group(const GroupOptions& opt, UdpSocket& sock, GroupReport& rep, const GroupMember& me)
		: opt_(opt), popt_(opt.peer), ui_(*opt.peer.ui), sock_(sock), rep_(rep), me_(me) {}

	void hostLocally();                      // server-less host: coordinate here
	void useServer(const StunAddress& srv, uint32_t room); // room 0 = create one
	void joinHost(const PeerInfo& host);     // server-less joiner

	void run();
	void chat();

private:
	// ── coordination
	void sendToCoord(GroupMsg m);
	void route(const std::vector<Outgoing>& out);
	void onCoordMsg(const GroupMsg& m, const StunAddress& from);
	void applyMembers(const std::vector<GroupMember>& list, bool started);
	void sendHello();
	void sendReport();

	// ── links
	Link* link(uint32_t token);
	Link& addLink(const GroupMember& m);
	void sendPair(Link& l, MsgType type, const StunAddress& to, uint32_t seq = 0, uint64_t t = 0);
	void sendResult(Link& l);
	void onPairMsg(const PeerMsg& m, const StunAddress& from);
	void punchRound(uint64_t now, bool keepalive);

	// ── I/O
	void onDatagram(const uint8_t* buf, ssize_t n, const StunAddress& from);
	void pump(int waitMs, bool readStdin);
	void onStdinLine(const std::string& line);

	// ── chat
	void onChatMsg(const GroupMsg& m, const StunAddress& from);
	void sendChat(Link& l, GroupType type, uint32_t id = 0, const std::string& text = "");
	void onChatLine(const std::string& line);
	void printChat(const std::string& who, const std::string& text, const char* color);
	std::string chatLabel(uint32_t token) const;

	// ── phases
	void waitForStart();
	void punchAll();
	void measureAll();
	void shareResults();

	const GroupOptions& opt_;
	const PeerOptions&  popt_;
	std::ostream&       ui_;
	UdpSocket&          sock_;
	GroupReport&        rep_;
	GroupMember         me_;

	std::unique_ptr<Room>    room_;      // server-less host only
	std::vector<StunAddress> coordCands_;
	StunAddress              coordAddr_;
	uint32_t                 coordToken_ = 0;
	uint32_t                 roomId_     = 0;
	bool                     creating_   = false;
	bool                     joined_     = false;
	uint64_t                 lastCoordMs_ = 0;

	std::vector<GroupMember> members_;
	std::map<uint32_t, Link> links_;
	bool                     started_ = false;
	bool                     startRequested_ = false;
	uint64_t                 startMs_ = 0;

	bool        stdinOpen_ = true;
	std::string stdinBuf_;

	struct Pending {
		uint32_t           id = 0;
		std::string        text;
		std::set<uint32_t> waiting; // tokens that have not acked yet
		int                tries = 0;
		uint64_t           nextMs = 0;
	};
	bool                   chatting_ = false;
	bool                   chatQuit_ = false;
	uint32_t               chatId_   = 0;
	std::vector<Pending>   pending_;
	std::set<std::pair<uint32_t, uint32_t>> seenChat_; // (from, id)
};

// ── setup ───────────────────────────────────────────────────────────────────

void Group::hostLocally() {
	roomId_ = coordToken_ = me_.info.token;
	room_ = std::make_unique<Room>(roomId_, coordToken_, me_.info.token, me_.info.family);
	room_->addLocal(me_, msNow());
	joined_ = true;
	members_ = room_->members();
}

void Group::useServer(const StunAddress& srv, uint32_t room) {
	coordCands_ = {srv};
	roomId_     = room;
	creating_   = room == 0;
}

void Group::joinHost(const PeerInfo& host) {
	roomId_ = coordToken_ = host.token;
	coordCands_.push_back(host.publicAddr);
	// Same router as the host: its LAN address works where hairpinning does not.
	if (popt_.allowLan && host.localAddr.valid && host.publicAddr.ip == me_.info.publicAddr.ip)
		coordCands_.push_back(host.localAddr);
}

// ── coordination ────────────────────────────────────────────────────────────

void Group::sendToCoord(GroupMsg m) {
	m.from = me_.info.token;
	m.to   = coordToken_;
	m.room = roomId_;
	if (room_) {
		route(room_->onMessage(m, StunAddress(), msNow()));
		return;
	}
	auto data = encodeGroupMsg(m);
	if (coordAddr_.valid) sock_.sendTo(data, coordAddr_);
	else for (const auto& a : coordCands_) sock_.sendTo(data, a);
}

void Group::route(const std::vector<Outgoing>& out) {
	for (const auto& o : out) {
		if (o.toToken == me_.info.token) {
			GroupMsg g;
			if (decodeGroupMsg(o.data.data(), o.data.size(), g)) onCoordMsg(g, StunAddress());
		} else if (o.to.valid) {
			sock_.sendTo(o.data, o.to);
		}
	}
}

void Group::sendHello() {
	GroupMsg h;
	h.type  = GroupType::Hello;
	h.flags = creating_ && !joined_ ? kHelloCreate : 0;
	h.self  = me_;
	sendToCoord(h);
}

void Group::onCoordMsg(const GroupMsg& m, const StunAddress& from) {
	if (m.to != me_.info.token) return;
	const bool local = !from.valid;
	if (!local) {
		bool known = coordAddr_.valid ? from == coordAddr_
			: std::find(coordCands_.begin(), coordCands_.end(), from) != coordCands_.end();
		if (!known) return;
		if (coordToken_ && m.from != coordToken_) return;
		if (roomId_ && m.room != roomId_) return;
	}
	if (m.type == GroupType::Reject)
		throw std::runtime_error(std::string("could not join: ") + rejectText(m.reason));

	lastCoordMs_ = msNow();
	switch (m.type) {
		case GroupType::Welcome:
			if (!joined_) {
				joined_      = true;
				coordToken_  = m.from;
				roomId_      = m.room;
				if (!local) coordAddr_ = from;
				if (creating_) {
					rep_.inviteCode = encodeRoomCode(roomId_);
					ui_ << "\n" CLR_BOLD "  Room code  : " CLR_RESET CLR_GREEN CLR_BOLD
						<< rep_.inviteCode << CLR_RESET "\n"
						<< "  Others join with: nat_check group --server-addr "
						<< opt_.serverAddr << " --join " << rep_.inviteCode << "\n";
				} else {
					ui_ << CLR_GREEN "  ✓ Joined the group" CLR_RESET "\n";
				}
				if (rep_.host)
					ui_ << "\n" CLR_BOLD "  Press Enter to start" CLR_RESET
						" once everyone has joined.\n" << std::flush;
				else
					ui_ << "  Waiting for the host to start...\n" << std::flush;
			}
			break;
		case GroupType::Members:
			applyMembers(m.members, m.started);
			break;
		case GroupType::Report:
			if (m.report.member) rep_.reports[m.report.member] = m.report;
			break;
		default:
			break;
	}
}

void Group::applyMembers(const std::vector<GroupMember>& list, bool started) {
	if (started_) return; // the list is frozen once the test runs
	std::set<uint32_t> now;
	for (const auto& gm : list) {
		now.insert(gm.info.token);
		if (gm.info.token == me_.info.token) continue;
		Link* l = link(gm.info.token);
		if (!l || !l->inMembers) {
			Link& nl = l ? *l : addLink(gm);
			nl.peer      = gm;
			nl.inMembers = true;
			ui_ << "  + " << std::left << std::setw(16) << gm.name << std::right << " "
				<< gm.info.publicAddr.str() << "  " << natLabel(gm.info)
				<< "  [" << list.size() << "/" << kMaxGroup << "]\n" << std::flush;
		}
	}
	for (auto it = links_.begin(); it != links_.end();) {
		if (it->second.inMembers && !now.count(it->first)) {
			ui_ << "  - " << it->second.peer.name << " left\n" << std::flush;
			if (!it->second.pasted) { it = links_.erase(it); continue; }
			it->second.inMembers = false;
		}
		++it;
	}
	members_ = list;

	if (started) {
		started_ = true;
		startMs_ = msNow();
		for (auto it = links_.begin(); it != links_.end();)
			it = it->second.inMembers ? std::next(it) : links_.erase(it);
		ui_ << "\n" CLR_BOLD "  Test started with " << members_.size() << " members" CLR_RESET "\n"
			<< std::flush;
	}
}

// ── links ───────────────────────────────────────────────────────────────────

Link* Group::link(uint32_t token) {
	auto it = links_.find(token);
	return it == links_.end() ? nullptr : &it->second;
}

Link& Group::addLink(const GroupMember& m) {
	Link& l = links_[m.info.token];
	l.peer      = m;
	l.createdMs = msNow();
	int spray   = popt_.spray >= 0 ? popt_.spray : (m.info.symmetricMapping ? 16 : 0);
	l.targets   = buildTargets(me_.info, m.info, spray, popt_.allowLan);
	if (popt_.log)
		for (const auto& t : l.targets)
			*popt_.log << CLR_BLUE "  target " << m.name << " " << t.addr.str()
				<< " (" << t.kind << ")\n" CLR_RESET;
	return l;
}

void Group::sendPair(Link& l, MsgType type, const StunAddress& to, uint32_t seq, uint64_t t) {
	PeerMsg m;
	m.type    = type;
	m.from    = me_.info.token;
	m.to      = l.peer.info.token;
	m.flags   = l.inbound ? kMsgFlagHeard : 0;
	m.natType = static_cast<uint8_t>(me_.info.natType);
	m.seq     = seq;
	m.timeUs  = t;
	sock_.sendTo(encodeMsg(m), to);
}

void Group::sendResult(Link& l) {
	PeerMsg m;
	m.type  = MsgType::Result;
	m.from  = me_.info.token;
	m.to    = l.peer.info.token;
	m.flags = kMsgFlagHeard;
	m.stats = l.stats;
	sock_.sendTo(encodeMsg(m), l.addr);
}

void Group::onPairMsg(const PeerMsg& m, const StunAddress& from) {
	if (m.to != me_.info.token) return;
	Link* lp = link(m.from);
	if (!lp) return;
	Link& l = *lp;
	l.lastHeardMs = msNow();

	if (!l.inbound) {
		l.inbound = true;
		l.addr    = from;
		l.path    = PathKind::Reflexive;
		for (const auto& t : l.targets)
			if (t.addr == from) l.path = pathKindFromId(t.kind);
		if (popt_.log)
			*popt_.log << CLR_GREEN "  ✓ first packet from " << l.peer.name << " at "
				<< from.str() << "\n" CLR_RESET;
	}
	if ((m.flags & kMsgFlagHeard) || m.type != MsgType::Probe) l.outbound = true;
	if (l.both() && !l.announced) {
		l.announced = true;
		l.connectMs = static_cast<int>(msNow() - l.createdMs);
		ui_ << CLR_GREEN "  ✓ " CLR_RESET << l.peer.name << " connected ("
			<< pathKindId(l.path) << ", " << l.addr.str() << ")\n" << std::flush;
	}

	switch (m.type) {
		case MsgType::Probe:
			// Answer only a peer that hasn't heard us yet (see peer.cpp).
			if (!(m.flags & kMsgFlagHeard)) sendPair(l, MsgType::Probe, from, ++l.probeSeq);
			break;
		case MsgType::Ping:
			if (l.pingSeen.insert(m.seq).second) ++l.stats.pingsReceived;
			sendPair(l, MsgType::Pong, from, m.seq, m.timeUs);
			break;
		case MsgType::Pong: {
			uint64_t now = nowUs();
			if (l.measured && m.seq < l.stats.pingsSent && m.timeUs <= now &&
				l.pongSeen.insert(m.seq).second) {
				l.rtts.push_back(static_cast<uint32_t>(std::min<uint64_t>(now - m.timeUs, UINT32_MAX)));
				++l.stats.pongsReceived;
			}
			break;
		}
		case MsgType::Result:
			l.gotResult = true;
			if (l.doneMeasuring) sendResult(l);
			break;
	}
}

void Group::punchRound(uint64_t now, bool keepalive) {
	for (auto& kv : links_) {
		Link& l = kv.second;
		if (now < l.nextProbeMs) continue;
		if (l.both()) {
			if (!keepalive || l.measured) continue;
			sendPair(l, MsgType::Probe, l.addr, ++l.probeSeq);
			l.nextProbeMs = now + 1000;
		} else if (l.inbound) {
			sendPair(l, MsgType::Probe, l.addr, ++l.probeSeq);
			l.nextProbeMs = now + 200;
		} else {
			for (const auto& t : l.targets) sendPair(l, MsgType::Probe, t.addr, ++l.probeSeq);
			l.nextProbeMs = now + 200;
		}
	}
}

// ── I/O ─────────────────────────────────────────────────────────────────────

void Group::onDatagram(const uint8_t* buf, ssize_t n, const StunAddress& from) {
	if (n <= 0) return;
	PeerMsg pm;
	if (decodeMsg(buf, static_cast<size_t>(n), pm)) {
		onPairMsg(pm, from);
		return;
	}
	GroupMsg gm;
	if (!decodeGroupMsg(buf, static_cast<size_t>(n), gm)) return; // STUN etc.
	if (gm.type == GroupType::Chat || gm.type == GroupType::ChatAck || gm.type == GroupType::Bye) {
		onChatMsg(gm, from);
		return;
	}
	if (room_ && gm.to == me_.info.token &&
		(gm.type == GroupType::Hello || gm.type == GroupType::Start || gm.type == GroupType::Report)) {
		route(room_->onMessage(gm, from, msNow()));
		return;
	}
	onCoordMsg(gm, from);
}

void Group::pump(int waitMs, bool readStdin) {
	pollfd fds[2] = {{sock_.fd(), POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
	const bool useStdin = readStdin && stdinOpen_;
	int r = ::poll(fds, useStdin ? 2 : 1, std::max(waitMs, 0));
	if (r <= 0) return;
	if (fds[0].revents & (POLLIN | POLLERR)) { // reading also clears ICMP errors
		uint8_t buf[1500];
		// Drain what is queued, but don't starve the timers.
		for (int i = 0; i < 64; ++i) {
			StunAddress from;
			ssize_t n = sock_.recvFrom(buf, sizeof(buf), 0, from);
			if (n < 0) break;
			onDatagram(buf, n, from);
		}
	}
	if (useStdin && (fds[1].revents & (POLLIN | POLLHUP))) {
		char cbuf[512];
		ssize_t n = ::read(STDIN_FILENO, cbuf, sizeof(cbuf));
		if (n <= 0) {
			stdinOpen_ = false;
			if (chatting_) chatQuit_ = true;
			else ui_ << "\n  (stdin closed — the group cannot be started from here any more)\n";
			return;
		}
		stdinBuf_.append(cbuf, static_cast<size_t>(n));
		size_t nl;
		while ((nl = stdinBuf_.find('\n')) != std::string::npos) {
			std::string one = stdinBuf_.substr(0, nl);
			stdinBuf_.erase(0, nl + 1);
			onStdinLine(one);
		}
	}
}

void Group::onStdinLine(const std::string& line) {
	if (chatting_) { onChatLine(line); return; }
	if (line.find_first_not_of(" \t\r") == std::string::npos) {
		if (members_.size() < 2) {
			ui_ << CLR_YELLOW "  Nobody has joined yet." CLR_RESET "\n" << std::flush;
			return;
		}
		if (room_) route(room_->start(msNow()));
		else startRequested_ = true;
		return;
	}
	PeerInfo p;
	std::string err;
	if (!decodePeerCode(line, p, err)) {
		ui_ << CLR_RED "  ✗ " << err << CLR_RESET "\n" << std::flush;
		return;
	}
	if (p.token == me_.info.token || p.groupHost) {
		ui_ << CLR_RED "  ✗ That is a group code — paste the code a joiner printed.\n" CLR_RESET
			<< std::flush;
		return;
	}
	if (p.family != me_.info.family) {
		ui_ << CLR_RED "  ✗ That member uses the other IP version (-4 / -6).\n" CLR_RESET << std::flush;
		return;
	}
	if (link(p.token)) {
		ui_ << "  (already known)\n" << std::flush;
		return;
	}
	GroupMember gm;
	gm.info = p;
	gm.name = p.publicAddr.str();
	addLink(gm).pasted = true;
	ui_ << "  Punching toward " << p.publicAddr.str()
		<< "; it appears in the list once its hello gets through.\n" << std::flush;
}

// ── phases ──────────────────────────────────────────────────────────────────

void Group::waitForStart() {
	const uint64_t t0 = msNow();
	uint64_t nextHello = t0, nextTick = t0 + 1000;
	bool hinted = false;

	while (!started_) {
		uint64_t now = msNow();
		if (now - t0 > 15 * 60 * 1000)
			throw std::runtime_error("gave up after waiting 15 minutes for the test to start");

		if (room_) {
			if (now >= nextTick) { route(room_->tick(now)); nextTick = now + 1000; }
		} else {
			if (now >= nextHello) {
				sendHello();
				if (startRequested_ && joined_) {
					GroupMsg s;
					s.type = GroupType::Start;
					sendToCoord(s);
				}
				nextHello = now + (joined_ && !startRequested_ ? 2000 : 500);
			}
			if (!joined_ && !hinted && now - t0 > 8000) {
				hinted = true;
				if (rep_.viaServer)
					throw std::runtime_error("no answer from the server at " + opt_.serverAddr +
						" — is `nat_check serve` running there, and is UDP open?");
				ui_ << CLR_YELLOW "  Not in the group yet. If the host is behind a strict NAT,\n"
					"  send the host your code (above) so it can let you in." CLR_RESET "\n" << std::flush;
			}
			if (joined_ && now - lastCoordMs_ > 30000)
				throw std::runtime_error(rep_.viaServer ? "lost contact with the server"
					: "lost contact with the host");
		}
		punchRound(now, true);
		pump(50, rep_.host);
	}
}

void Group::punchAll() {
	auto pending = [&] {
		size_t n = 0;
		for (const auto& kv : links_) n += !kv.second.both();
		return n;
	};
	if (pending() == 0) return;
	ui_ << "  Connecting to " << pending() << " member" << (pending() == 1 ? "" : "s")
		<< " (up to " << popt_.punchSecs << " s)...\n" << std::flush;
	const uint64_t deadline = startMs_ + static_cast<uint64_t>(popt_.punchSecs) * 1000;
	uint64_t nextDot = msNow() + 5000;
	while (pending() > 0 && msNow() < deadline) {
		uint64_t now = msNow();
		if (now >= nextDot) {
			ui_ << "  ... still trying " << pending() << " link(s), "
				<< (deadline - now) / 1000 << " s left\n" << std::flush;
			nextDot = now + 5000;
		}
		punchRound(now, true);
		pump(20, false);
	}
	// Make sure each peer hears that we hear it.
	for (auto& kv : links_)
		if (kv.second.inbound)
			for (int i = 0; i < 3; ++i)
				sendPair(kv.second, MsgType::Probe, kv.second.addr, ++kv.second.probeSeq);
}

void Group::measureAll() {
	std::vector<Link*> ml;
	for (auto& kv : links_)
		if (kv.second.both()) { kv.second.measured = true; ml.push_back(&kv.second); }
	if (ml.empty()) return;

	ui_ << "  Measuring " << ml.size() << " link" << (ml.size() == 1 ? "" : "s") << ": "
		<< popt_.pings << " pings every " << popt_.intervalMs << " ms each...\n" << std::flush;
	const uint32_t pings = static_cast<uint32_t>(popt_.pings);
	const uint64_t t0 = msNow();
	const uint64_t hardStop = t0 + static_cast<uint64_t>(popt_.intervalMs) * pings + 15000;
	uint64_t nextPing = t0, lastPing = t0, nextResult = 0;
	bool pingsDone = false;

	for (;;) {
		uint64_t now = msNow();
		if (now >= hardStop) break;
		if (!pingsDone && ml.front()->stats.pingsSent < pings && now >= nextPing) {
			for (Link* l : ml) sendPair(*l, MsgType::Ping, l->addr, l->stats.pingsSent++, nowUs());
			lastPing = now;
			nextPing = now + static_cast<uint64_t>(popt_.intervalMs);
		}
		if (!pingsDone && ml.front()->stats.pingsSent >= pings) {
			uint32_t maxRtt = 0;
			bool all = true;
			for (Link* l : ml) {
				for (uint32_t r : l->rtts) maxRtt = std::max(maxRtt, r);
				all = all && l->stats.pongsReceived == l->stats.pingsSent;
			}
			uint64_t grace = std::max<uint64_t>(1000, 3ull * maxRtt / 1000);
			if (all || now >= lastPing + grace) {
				pingsDone = true;
				for (Link* l : ml) { fillRttStats(l->rtts, l->stats); l->doneMeasuring = true; }
			}
		}
		if (pingsDone) {
			bool all = true;
			for (Link* l : ml) all = all && l->gotResult;
			if (all) break;
			if (now >= nextResult) {
				for (Link* l : ml) if (!l->gotResult) sendResult(*l);
				nextResult = now + 300;
			}
		}
		const bool morePings = !pingsDone && ml.front()->stats.pingsSent < pings;
		pump(morePings ? static_cast<int>(std::min<uint64_t>(nextPing > now ? nextPing - now : 0, 50)) : 20,
		     false);
	}
	if (!pingsDone)
		for (Link* l : ml) { fillRttStats(l->rtts, l->stats); l->doneMeasuring = true; }
}

void Group::sendReport() {
	GroupMsg m;
	m.type   = GroupType::Report;
	m.have   = static_cast<uint8_t>(rep_.reports.size());
	m.report = rep_.reports[me_.info.token];
	sendToCoord(m);
}

void Group::shareResults() {
	MemberReport mine;
	mine.member = me_.info.token;
	for (const auto& gm : members_) {
		const Link* l = link(gm.info.token);
		if (!l) continue;
		LinkReport lr;
		lr.peer      = gm.info.token;
		lr.inbound   = l->inbound;
		lr.outbound  = l->outbound;
		lr.measured  = l->measured;
		lr.path      = l->path;
		lr.connectMs = l->connectMs;
		lr.stats     = l->stats;
		mine.links.push_back(lr);
	}
	rep_.reports[me_.info.token] = mine;

	ui_ << "  Sharing results...\n" << std::flush;
	const uint64_t t0 = msNow();
	uint64_t nextSend = t0, doneAt = 0;
	auto haveAll = [&] { return rep_.reports.size() >= members_.size(); };
	for (;;) {
		uint64_t now = msNow();
		if (now >= nextSend) { sendReport(); nextSend = now + 500; }
		if (room_) {
			// The host coordinates: stay until everyone has everything.
			if (room_->allComplete() || now - t0 > 20000) break;
		} else if (haveAll()) {
			// Tell the coordinator we're complete, a few times, while still
			// answering anyone who is a little behind.
			if (!doneAt) doneAt = now;
			if (now - doneAt > 1200) break;
		} else if (now - t0 > 20000) {
			break;
		}
		pump(50, false);
	}
	rep_.complete = haveAll();
}

// ── chat ────────────────────────────────────────────────────────────────────

volatile std::sig_atomic_t gInterrupted = 0;
void onSigint(int) { gInterrupted = 1; }

std::string Group::chatLabel(uint32_t token) const {
	for (size_t i = 0; i < members_.size(); ++i)
		if (members_[i].info.token == token) return label(i) + " " + members_[i].name;
	return "?";
}

void Group::printChat(const std::string& who, const std::string& text, const char* color) {
	char hhmm[8] = "--:--";
	std::time_t t = std::time(nullptr);
	if (std::tm* tm = std::localtime(&t)) std::strftime(hhmm, sizeof(hhmm), "%H:%M", tm);
	// \r + erase line: the message replaces the "> " prompt, which is redrawn.
	ui_ << "\r\033[2K  " CLR_BLUE << hhmm << CLR_RESET " " << color << CLR_BOLD << who
		<< CLR_RESET ": " << text << "\n> " << std::flush;
}

void Group::sendChat(Link& l, GroupType type, uint32_t id, const std::string& text) {
	GroupMsg m;
	m.type   = type;
	m.from   = me_.info.token;
	m.to     = l.peer.info.token;
	m.chatId = id;
	m.text   = text;
	sock_.sendTo(encodeGroupMsg(m), l.addr);
}

void Group::onChatMsg(const GroupMsg& m, const StunAddress& from) {
	if (!chatting_ || m.to != me_.info.token) return;
	Link* l = link(m.from);
	if (!l || !l->both()) return;
	(void)from;
	l->lastHeardMs = msNow();
	switch (m.type) {
		case GroupType::Chat:
			sendChat(*l, GroupType::ChatAck, m.chatId);
			if (l->gone) {
				l->gone = false;
				ui_ << "\r\033[2K  " << chatLabel(m.from) << " is back\n> " << std::flush;
			}
			if (seenChat_.insert({m.from, m.chatId}).second && !m.text.empty())
				printChat(chatLabel(m.from), m.text, CLR_CYAN);
			break;
		case GroupType::ChatAck:
			for (auto& p : pending_)
				if (p.id == m.chatId) p.waiting.erase(m.from);
			break;
		case GroupType::Bye:
			if (!l->gone) {
				l->gone = true;
				ui_ << "\r\033[2K  " CLR_YELLOW << chatLabel(m.from) << " left the chat"
					CLR_RESET "\n> " << std::flush;
			}
			break;
		default:
			break;
	}
}

void Group::onChatLine(const std::string& raw) {
	std::string line = sanitizeText(raw);
	auto start = line.find_first_not_of(' ');
	if (start == std::string::npos) { ui_ << "> " << std::flush; return; }
	line = line.substr(start);

	if (line == "/quit" || line == "/exit" || line == "/q") { chatQuit_ = true; return; }
	if (line == "/who") {
		for (size_t i = 0; i < members_.size(); ++i) {
			const auto& gm = members_[i];
			ui_ << "  " << label(i) << " " << pad(gm.name, 17);
			if (gm.info.token == me_.info.token) ui_ << CLR_CYAN "you" CLR_RESET;
			else if (const Link* l = link(gm.info.token))
				ui_ << (!l->both() ? CLR_RED "no direct path" CLR_RESET
					: l->gone ? CLR_YELLOW "left" CLR_RESET : CLR_GREEN "in the chat" CLR_RESET);
			else ui_ << CLR_RED "no direct path" CLR_RESET;
			ui_ << "\n";
		}
		ui_ << "> " << std::flush;
		return;
	}
	if (line[0] == '/') {
		ui_ << "  Commands: /who (members), /quit (leave)\n> " << std::flush;
		return;
	}

	Pending p;
	p.id   = ++chatId_;
	p.text = line;
	for (auto& kv : links_)
		if (kv.second.both() && !kv.second.gone) p.waiting.insert(kv.first);
	if (p.waiting.empty()) {
		ui_ << CLR_YELLOW "  (nobody to send to)" CLR_RESET "\n> " << std::flush;
		return;
	}
	pending_.push_back(p);
	ui_ << "> " << std::flush;
}

void Group::chat() {
	std::vector<std::string> reach, noPath;
	for (size_t i = 0; i < members_.size(); ++i) {
		const auto& gm = members_[i];
		if (gm.info.token == me_.info.token) continue;
		const Link* l = link(gm.info.token);
		(l && l->both() ? reach : noPath).push_back(label(i) + " " + gm.name);
	}
	auto list = [](const std::vector<std::string>& v) {
		std::string s;
		for (size_t i = 0; i < v.size(); ++i) s += (i ? ", " : "") + v[i];
		return s;
	};
	if (reach.empty()) {
		ui_ << "  (no chat: no member is reachable directly)\n";
		return;
	}
	ui_ << CLR_BOLD "  Chat" CLR_RESET " with " << list(reach)
		<< " — plain text, sent directly, not encrypted.\n";
	if (!noPath.empty())
		ui_ << CLR_YELLOW "  No direct path to " << list(noPath) << ": they won't see your messages."
			CLR_RESET "\n";
	ui_ << "  Type a message and press Enter. /who lists members, /quit leaves.\n> " << std::flush;

	chatting_ = true;
	gInterrupted = 0;
	auto oldHandler = std::signal(SIGINT, onSigint);
	const uint64_t t0 = msNow();
	for (auto& kv : links_) kv.second.lastHeardMs = std::max(kv.second.lastHeardMs, t0);
	uint64_t nextKeep = t0;

	while (!chatQuit_ && !gInterrupted) {
		uint64_t now = msNow();
		// Keep every NAT mapping open, and notice members that went away.
		if (now >= nextKeep) {
			for (auto& kv : links_) {
				Link& l = kv.second;
				if (!l.both()) continue;
				sendPair(l, MsgType::Probe, l.addr, ++l.probeSeq);
				if (!l.gone && now - l.lastHeardMs > 30000) {
					l.gone = true;
					ui_ << "\r\033[2K  " CLR_YELLOW << chatLabel(kv.first)
						<< " stopped answering" CLR_RESET "\n> " << std::flush;
				}
			}
			nextKeep = now + 5000;
		}
		// Resend until every recipient acked, 6 tries over ~3 s.
		for (auto it = pending_.begin(); it != pending_.end();) {
			Pending& p = *it;
			if (p.waiting.empty()) { it = pending_.erase(it); continue; }
			if (now >= p.nextMs) {
				if (p.tries >= 6) {
					std::string who;
					for (uint32_t t : p.waiting) who += (who.empty() ? "" : ", ") + chatLabel(t);
					ui_ << "\r\033[2K  " CLR_RED "(not delivered to " << who << ")" CLR_RESET
						"\n> " << std::flush;
					it = pending_.erase(it);
					continue;
				}
				for (uint32_t t : p.waiting)
					if (Link* l = link(t)) sendChat(*l, GroupType::Chat, p.id, p.text);
				++p.tries;
				p.nextMs = now + 500;
			}
			++it;
		}
		bool anyone = false;
		for (const auto& kv : links_) anyone = anyone || (kv.second.both() && !kv.second.gone);
		if (!anyone && pending_.empty()) {
			ui_ << "\r\033[2K  Everyone else has left.\n";
			break;
		}
		pump(100, true);
	}

	for (int i = 0; i < 3; ++i)
		for (auto& kv : links_)
			if (kv.second.both() && !kv.second.gone) sendChat(kv.second, GroupType::Bye);
	std::signal(SIGINT, oldHandler);
	chatting_ = false;
	ui_ << "\r\033[2K  Left the chat.\n" << std::flush;
}

void Group::run() {
	waitForStart();
	punchAll();
	measureAll();
	shareResults();
	rep_.members = members_;
	rep_.pairs   = analyzePairs(members_, rep_.reports);
}

} // namespace

GroupReport runGroup(const GroupOptions& opt) {
	const PeerOptions& popt = opt.peer;
	std::ostream& ui = *popt.ui;
	GroupReport rep;
	rep.host      = opt.join.empty();
	rep.viaServer = !opt.serverAddr.empty();

	// Work out how we are joining before spending time on detection.
	PeerInfo hostInfo;
	uint32_t room = 0;
	StunAddress server;
	if (!rep.host) {
		if (looksLikePeerCode(opt.join)) {
			std::string err;
			if (!decodePeerCode(opt.join, hostInfo, err)) throw std::runtime_error("--join: " + err);
			if (!hostInfo.groupHost)
				throw std::runtime_error("--join: that is a code for `nat_check peer`, not a group code");
			if (rep.viaServer)
				throw std::runtime_error("--join: an NC1- group code joins the host directly; "
					"drop --server-addr (or use the host's room code)");
			if (hostInfo.family != popt.family)
				throw std::runtime_error(std::string("the host is using ") +
					(hostInfo.family == AF_INET6 ? "IPv6 (-6)" : "IPv4") + " — use the same");
		} else if (!decodeRoomCode(opt.join, room)) {
			throw std::runtime_error("--join: not a room code (like K7Q-4M2) or an NC1- group code");
		} else if (!rep.viaServer) {
			throw std::runtime_error("--join: a room code needs --server-addr <the server>");
		}
	}
	if (rep.viaServer) {
		std::string host;
		uint16_t port = kDefaultServePort;
		if (!splitHostPort(opt.serverAddr, host, port) || host.empty())
			throw std::runtime_error("--server-addr: cannot parse '" + opt.serverAddr + "'");
		std::string ip = resolveHost(host, popt.family);
		if (ip.empty())
			throw std::runtime_error("--server-addr: cannot resolve '" + host + "' for " +
				(popt.family == AF_INET6 ? "IPv6" : "IPv4"));
		server = StunAddress(ip, port);
	}

	GroupMember me;
	me.name             = sanitizeName(opt.name.empty() ? defaultName() : opt.name);
	if (me.name.empty()) me.name = "member";
	me.info.family      = popt.family;
	me.info.token       = randomToken();
	rep.myToken         = me.info.token;

	if (popt.detect) {
		ui << "  Step 1/3 — detecting this network's NAT type..." << std::endl;
		DetectOptions d;
		d.family       = popt.family;
		d.extraServers = popt.extraServers;
		d.timing       = popt.timing;
		d.log          = popt.log;
		rep.detect     = checkNat(d);
		rep.detectRan  = true;
		me.info.natType = rep.detect.type;
		ui << "  NAT type   : " << natTypeColor(rep.detect.type) << CLR_BOLD
			<< natTypeName(rep.detect.type) << CLR_RESET << "\n";
		if (rep.detect.type == NatType::UdpBlocked)
			throw std::runtime_error("UDP is blocked on this network — a direct test cannot work");
	} else {
		ui << "  Step 1/3 — NAT type detection skipped (--no-detect)" << std::endl;
	}

	UdpSocket sock(popt.family);
	sock.bind(popt.localPort);
	me.info.localAddr = localOutboundAddr(popt.family, sock.localPort());
	ui << "  Step 2/3 — finding this socket's public address..." << std::endl;
	StunAddress keepalive;
	discoverMapping(sock, popt, me.info, keepalive);
	ui << "  Public     : " CLR_CYAN << me.info.publicAddr.str() << CLR_RESET
		<< (me.info.symmetricMapping ? CLR_YELLOW "  (changes per destination — symmetric)" CLR_RESET : "")
		<< "\n  Name       : " << me.name << "\n";
	rep.myCode = encodePeerCode(me.info);

	Group g(opt, sock, rep, me);
	ui << "\n  Step 3/3 — ";
	if (rep.host && rep.viaServer) {
		ui << "opening a room on " << opt.serverAddr << "...\n" << std::flush;
		g.useServer(server, 0);
	} else if (rep.host) {
		PeerInfo inv = me.info;
		inv.groupHost  = true;
		rep.inviteCode = encodePeerCode(inv);
		ui << "hosting a group\n\n" CLR_BOLD "  Group code : " CLR_RESET CLR_GREEN CLR_BOLD
			<< rep.inviteCode << CLR_RESET "\n"
			<< "  Others join with: nat_check group --join <group code>\n";
		const bool open = me.info.natType == NatType::OpenInternet || me.info.natType == NatType::FullCone;
		if (!open)
			ui << CLR_YELLOW "  Your NAT is "
				<< (me.info.natType == NatType::Unknown ? "unknown" : natTypeName(me.info.natType))
				<< ": joiners can only get in after you send to them. Paste\n"
				"  each joiner's code here (one per line) when they show it to you.\n"
				"  Tip: with `nat_check serve` on a public server nobody has to paste back." CLR_RESET "\n";
		ui << "\n" CLR_BOLD "  Press Enter to start" CLR_RESET " once everyone has joined.\n" << std::flush;
		g.hostLocally();
	} else if (rep.viaServer) {
		ui << "joining room " << encodeRoomCode(room) << " on " << opt.serverAddr << "...\n" << std::flush;
		g.useServer(server, room);
	} else {
		ui << "joining " << hostInfo.publicAddr.str() << "...\n"
			<< "  Your code  : " CLR_GREEN << rep.myCode << CLR_RESET "\n"
			<< "  (the host needs it only if its NAT is strict and you don't show up)\n" << std::flush;
		g.joinHost(hostInfo);
	}
	g.run();
	if (opt.onResult) opt.onResult(rep);
	if (opt.chat) g.chat();
	return rep;
}

// ── Reporting ───────────────────────────────────────────────────────────────

bool groupAllConnected(const GroupReport& r) {
	if (r.pairs.empty()) return false;
	for (const auto& p : r.pairs)
		if (!p.connected()) return false;
	return true;
}

namespace {



const PairResult* pairOf(const GroupReport& r, size_t a, size_t b) {
	if (a > b) std::swap(a, b);
	for (const auto& p : r.pairs)
		if (p.a == a && p.b == b) return &p;
	return nullptr;
}

} // namespace

void printGroupReport(const GroupReport& r) {
	std::cout << "\n" CLR_BOLD "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
		"  Group Result\n" CLR_RESET
		"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";
	const size_t n = r.members.size();
	for (size_t i = 0; i < n; ++i) {
		const auto& m = r.members[i];
		std::cout << "  " CLR_BOLD << label(i) << CLR_RESET "  " << pad(m.name, 17)
			<< pad(m.info.publicAddr.str(), 24) << natLabel(m.info)
			<< (m.info.token == r.myToken ? CLR_CYAN "  (you)" CLR_RESET : "") << "\n";
	}

	// Matrix: row = whose pings, column = to whom.
	constexpr size_t kCell = 10;
	std::cout << "\n" CLR_BOLD "  Round trip" CLR_RESET " (row's pings to column)\n     ";
	for (size_t j = 0; j < n; ++j) std::cout << CLR_BOLD << rpad(label(j), kCell) << CLR_RESET;
	std::cout << "\n";
	for (size_t i = 0; i < n; ++i) {
		std::cout << "    " CLR_BOLD << label(i) << CLR_RESET;
		for (size_t j = 0; j < n; ++j) {
			std::string cell, color;
			if (i == j) {
				cell = "—";
			} else if (const PairResult* p = pairOf(r, i, j)) {
				int64_t rtt = i < j ? p->rttAbUs : p->rttBaUs;
				if (p->connected() && rtt >= 0) { cell = fmtMs(rtt); color = CLR_GREEN; }
				else if (p->connected())        { cell = "✓";        color = CLR_GREEN; }
				else if (p->aToB || p->bToA)    { cell = "1-way";    color = CLR_YELLOW; }
				else                            { cell = "✗";        color = CLR_RED; }
			}
			std::cout << color << rpad(cell, kCell) << (color.empty() ? "" : CLR_RESET);
		}
		std::cout << "\n";
	}

	std::cout << "\n" CLR_BOLD "  Pairs\n" CLR_RESET;
	size_t ok = 0;
	for (const auto& p : r.pairs) {
		const std::string A = label(p.a), B = label(p.b);
		std::cout << "    " << A << " ↔ " << B << "  ";
		if (p.connected()) {
			++ok;
			std::cout << CLR_GREEN "works   " CLR_RESET << pad(pathKindId(p.path), 15);
			int64_t rtt = p.rttAbUs >= 0 ? p.rttAbUs : p.rttBaUs;
			if (rtt >= 0) std::cout << "RTT " << fmtMs(rtt);
			if (p.jitterUs >= 0) std::cout << ", jitter " << fmtMs(p.jitterUs);
			if (p.measured)
				std::cout << ", loss " << A << "→" << B << " " << p.lossAbPct << "%  "
					<< B << "→" << A << " " << p.lossBaPct << "%";
		} else if (p.aToB || p.bToA) {
			std::cout << CLR_YELLOW "one-way " CLR_RESET << (p.aToB ? A + " → " + B : B + " → " + A)
				<< " only";
		} else {
			std::cout << CLR_RED "no path " CLR_RESET << "(predicted "
				<< p2pVerdictName(p.prediction.verdict) << ")";
		}
		if (!p.connected() && p.via >= 0)
			std::cout << CLR_YELLOW "; both reach " << label(static_cast<size_t>(p.via))
				<< ", which could relay for them" CLR_RESET;
		if (p.missingReport) std::cout << CLR_YELLOW "  (one side's results missing)" CLR_RESET;
		std::cout << "\n";
	}

	std::cout << "\n  " CLR_BOLD "Verdict:" CLR_RESET " ";
	if (r.pairs.empty())
		std::cout << CLR_YELLOW "Nobody else took part." CLR_RESET "\n";
	else if (ok == r.pairs.size())
		std::cout << CLR_GREEN "Every pair connects directly (" << ok << "/" << r.pairs.size()
			<< ")." CLR_RESET "\n";
	else
		std::cout << (ok ? CLR_YELLOW : CLR_RED) << ok << " of " << r.pairs.size()
			<< " pairs connect directly." CLR_RESET "\n";
	if (!r.complete)
		std::cout << CLR_YELLOW "  Not every member's results arrived; those pairs show only\n"
			"  what the other side saw." CLR_RESET "\n";
	std::cout << "\n";
}

void writeGroupJson(JsonWriter& j, const GroupReport& r) {
	j.key("mode").value("group");
	j.key("role").value(r.host ? "host" : "member");
	j.key("coordinator").value(r.viaServer ? "server" : "host");
	j.key("inviteCode").value(r.inviteCode);
	if (r.detectRan) {
		j.key("detection").beginObject();
		writeResultJson(j, r.detect);
		j.endObject();
	}
	j.key("members").beginArray();
	for (size_t i = 0; i < r.members.size(); ++i) {
		const auto& m = r.members[i];
		j.beginObject();
		j.key("label").value(label(i));
		j.key("name").value(m.name);
		j.key("you").value(m.info.token == r.myToken);
		j.key("natType").value(natTypeId(m.info.natType));
		j.key("symmetricMapping").value(m.info.symmetricMapping);
		j.key("publicAddress").value(m.info.publicAddr);
		j.key("localAddress").value(m.info.localAddr);
		j.endObject();
	}
	j.endArray();
	auto optMs = [&](const char* k, int64_t us) {
		if (us >= 0) j.key(k).value(us / 1000.0, 2); else j.key(k).null();
	};
	auto optPct = [&](const char* k, int v) {
		if (v >= 0) j.key(k).value(v); else j.key(k).null();
	};
	j.key("pairs").beginArray();
	for (const auto& p : r.pairs) {
		j.beginObject();
		j.key("a").value(label(p.a));
		j.key("b").value(label(p.b));
		j.key("aToB").value(p.aToB);
		j.key("bToA").value(p.bToA);
		j.key("connected").value(p.connected());
		j.key("path").value(pathKindId(p.path));
		j.key("prediction").value(p2pVerdictId(p.prediction.verdict));
		optMs("rttAbMs", p.rttAbUs);
		optMs("rttBaMs", p.rttBaUs);
		optMs("jitterMs", p.jitterUs);
		optPct("lossAbPct", p.lossAbPct);
		optPct("lossBaPct", p.lossBaPct);
		if (p.via >= 0) j.key("relayVia").value(label(static_cast<size_t>(p.via)));
		else j.key("relayVia").null();
		j.key("missingReport").value(p.missingReport);
		j.endObject();
	}
	j.endArray();
	j.key("complete").value(r.complete);
	j.key("allConnected").value(groupAllConnected(r));
}
