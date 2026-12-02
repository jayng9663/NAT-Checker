#include "group.hpp"

#include "colors.hpp"
#include "group_room.hpp"
#include "json.hpp"
#include "line_editor.hpp"
#include "output.hpp"
#include "term.hpp"
#include "udp_socket.hpp"

#include <algorithm>
#include <cctype>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <iomanip>
#include <iostream>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>

#include <poll.h>
#include <unistd.h>

namespace {

// ── timing ──────────────────────────────────────────────────────────────────
constexpr uint64_t kPunchFastMs  = 200;   // probe interval while punching
constexpr uint64_t kPunchSlowMs  = 3000;  // ... after --punch-time ran out
constexpr uint64_t kPingMs       = 1000;  // live ping on every direct link
constexpr size_t   kWindow       = 60;    // pings the live numbers cover
constexpr uint64_t kHelloMs      = 5000;  // keepalive to the coordinator
constexpr uint64_t kReportMs     = 5000;  // share results
constexpr uint64_t kRoomTickMs   = 3000;  // host: member list / drop quiet members
constexpr uint64_t kLinkDownMs   = 15000; // no packet from a member this long: link lost
constexpr uint64_t kCoordLostMs  = 30000; // no member list this long: coordinator lost
constexpr uint64_t kChatRetryMs  = 600;
constexpr int      kChatTries    = 6;
constexpr uint64_t kStaleMs      = 20000; // older results are marked in /status

uint64_t msNow() { return nowUs() / 1000; }

std::string label(size_t i) { return std::string(1, static_cast<char>('A' + i)); }

std::string fmtMs(int64_t us) {
	std::ostringstream os;
	os << std::fixed << std::setprecision(1) << us / 1000.0 << " ms";
	return os.str();
}

std::string hhmm() {
	char buf[8] = "--:--";
	std::time_t t = std::time(nullptr);
	if (std::tm* tm = std::localtime(&t)) std::strftime(buf, sizeof(buf), "%H:%M", tm);
	return buf;
}

std::string defaultName() {
	char buf[256] = {};
	if (gethostname(buf, sizeof(buf) - 1) != 0) return "member";
	std::string h(buf);
	h = sanitizeName(h.substr(0, h.find('.')));
	return h.empty() ? "member" : h;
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

// Pads to `w` columns (left- or right-aligned), counting terminal columns.
std::string pad(const std::string& s, size_t w) {
	size_t c = textWidth(s);
	return c >= w ? s : s + std::string(w - c, ' ');
}
std::string rpad(const std::string& s, size_t w) {
	size_t c = textWidth(s);
	return c >= w ? s : std::string(w - c, ' ') + s;
}

std::string joinList(const std::vector<std::string>& v) {
	std::string s;
	for (size_t i = 0; i < v.size(); ++i) s += (i ? ", " : "") + v[i];
	return s;
}

volatile std::sig_atomic_t gStop = 0;
void onSignal(int) { gStop = 1; }

// ── screen ──────────────────────────────────────────────────────────────────
// Interactive: the input line stays at the bottom and everything else is
// printed above it. Otherwise (stdin or the output not a terminal): plain lines.
class Screen {
public:
	Screen(std::ostream& ui, int fd, bool interactive)
		: ui_(ui), fd_(fd), interactive_(interactive) {}

	bool interactive() const { return interactive_; }
	LineEditor& editor() { return ed_; }

	void line(const std::string& s) {
		if (!interactive_) {
			ui_ << s << "\n" << std::flush;
			return;
		}
		write("\r\033[2K" + s + "\r\n" + ed_.render(terminalColumns(fd_)));
	}
	void lines(const std::string& block) {
		std::istringstream in(block);
		std::string l;
		while (std::getline(in, l)) line(l);
	}
	void redraw() {
		if (interactive_) write(ed_.render(terminalColumns(fd_)));
	}
	void clearInput() {
		if (interactive_) write("\r\033[2K");
	}

private:
	void write(const std::string& s) {
		ui_.flush();
		std::string t = forTerminal(s, fd_);
		for (size_t off = 0; off < t.size();) {
			ssize_t n = ::write(fd_, t.data() + off, t.size() - off);
			if (n <= 0) break;
			off += static_cast<size_t>(n);
		}
	}

	std::ostream& ui_;
	int           fd_;
	bool          interactive_;
	LineEditor    ed_;
};

// ── one direct link to another member ───────────────────────────────────────
struct Link {
	GroupMember              peer;
	std::vector<PunchTarget> targets;
	bool        inMembers = false;   // listed by the coordinator
	bool        pasted    = false;   // the host pasted this member's code
	uint64_t    createdMs = 0;
	uint64_t    nextProbeMs = 0;
	uint32_t    probeSeq  = 0;

	bool        inbound  = false;    // its packets reach us
	bool        outbound = false;    // it confirmed ours reach it
	StunAddress addr;                // where its packets come from
	PathKind    path = PathKind::None;
	int         connectMs = -1;
	bool        announced = false;
	bool        failNoticed = false;
	bool        down = false;        // was connected, then went silent
	uint64_t    lastHeardMs = 0;

	// Live measurement over the last kWindow pings each way.
	uint32_t             pingSeq = 0;
	uint64_t             nextPingMs = 0;
	std::deque<uint32_t> rtts;
	std::set<uint32_t>   pongSeen;
	std::set<uint32_t>   inSeen;     // its ping sequence numbers that arrived
	uint32_t             inMax = 0;

	bool both() const { return inbound && outbound; }
	bool up() const { return both() && !down; }

	void notePing(uint32_t seq) {
		inMax = inSeen.empty() ? seq : std::max(inMax, seq);
		inSeen.insert(seq);
		while (!inSeen.empty() && *inSeen.begin() + kWindow <= inMax) inSeen.erase(inSeen.begin());
	}
	uint32_t pingsExpected() const {
		return inSeen.empty() ? 0 : static_cast<uint32_t>(std::min<uint64_t>(inMax + 1ull, kWindow));
	}
	int64_t rttAvgUs() const {
		if (rtts.empty()) return -1;
		uint64_t sum = 0;
		for (uint32_t r : rtts) sum += r;
		return static_cast<int64_t>(sum / rtts.size());
	}
};

class Group {
public:
	Group(const GroupOptions& opt, UdpSocket& sock, GroupReport& rep, const GroupMember& me,
	      Screen& screen)
		: opt_(opt), popt_(opt.peer), sock_(sock), rep_(rep), me_(me), scr_(screen) {
		log_ = scr_.interactive() ? (popt_.log ? &logBuf_ : nullptr) : popt_.log;
	}

	void hostLocally();                                    // server-less host
	void useServer(const StunAddress& srv, uint32_t room); // room 0 = open one
	void joinHost(const PeerInfo& host);                   // server-less joiner

	void run();
	GroupReport status();

private:
	// coordination
	void sendToCoord(GroupMsg m);
	void route(const std::vector<Outgoing>& out);
	void dispatchLocal(const GroupMsg& g);
	void onCoordMsg(const GroupMsg& m, const StunAddress& from);
	void applyMembers(const std::vector<GroupMember>& list);
	void sendHello();
	void sendReport();
	MemberReport myReport() const;
	bool coordReachable() const;

	// links
	Link* link(uint32_t token);
	Link& addLink(const GroupMember& m);
	void sendPair(Link& l, MsgType type, const StunAddress& to, uint32_t seq = 0, uint64_t t = 0);
	void onPairMsg(const PeerMsg& m, const StunAddress& from);
	void tickLinks(uint64_t now);

	// chat
	void onChatMsg(const GroupMsg& m, const StunAddress& from);
	void sendMember(uint32_t token, GroupMsg m, bool direct, bool preferCoord = false);
	void sendRelay(uint32_t token, const GroupMsg& m, uint32_t viaMember); // 0: coordinator
	uint32_t relayFor(uint32_t token);            // member that carries our chat to it, or 0
	void onMemberRelay(const GroupMsg& m, const StunAddress& from);
	void onMemberReport(const GroupMsg& m, const StunAddress& from);
	std::string routeText(uint32_t token);        // how chat reaches it, for /who
	void onInput(const std::string& line);
	void command(const std::string& cmd);
	void tickChat(uint64_t now);
	std::string nameOf(uint32_t token) const;

	// output
	void note(const char* color, const char* icon, const std::string& text);
	void say(const std::string& who, const char* color, const std::string& text);
	void header();

	// I/O
	void onDatagram(const uint8_t* buf, ssize_t n, const StunAddress& from);
	void pump(int waitMs);
	void drainLog();

	const GroupOptions& opt_;
	const PeerOptions&  popt_;
	UdpSocket&          sock_;
	GroupReport&        rep_;
	GroupMember         me_;
	Screen&             scr_;
	std::ostream*       log_ = nullptr;
	std::ostringstream  logBuf_;

	std::unique_ptr<Room>    room_;       // server-less host only
	std::vector<StunAddress> coordCands_;
	StunAddress              coordAddr_;
	uint32_t                 coordToken_ = 0;
	uint32_t                 roomId_     = 0;
	bool                     creating_   = false;
	bool                     joined_     = false;
	uint64_t                 lastCoordMs_ = 0;
	bool                     coordLost_  = false;

	std::vector<GroupMember>     members_;
	std::map<uint32_t, Link>     links_;
	std::map<uint32_t, uint64_t> reportAt_;
	std::set<uint32_t>           canRelay_;   // members that sent us results directly:
	                                          // a build that also relays for others
	bool                         waitingShown_ = false;

	struct Pending {
		uint32_t           id = 0;
		std::string        text;
		std::set<uint32_t> waiting; // members that have not acked yet
		int                tries = 0;
		uint64_t           nextMs = 0;
	};
	uint32_t                 chatId_ = 0;
	std::vector<Pending>     pending_;
	std::set<std::pair<uint32_t, uint32_t>> seenChat_; // (from, id)

	// For the end-to-end tests only: ignore every direct packet from the
	// member with this name, as if a firewall dropped them.
	std::string testDrop_ = std::getenv("NATCHECK_TEST_DROP") ? std::getenv("NATCHECK_TEST_DROP") : "";
	bool testDropped(uint32_t token, const StunAddress& from) const {
		if (testDrop_.empty() || token == coordToken_) return false;
		auto it = links_.find(token);
		if (it == links_.end() || it->second.peer.name != testDrop_) return false;
		// Relayed by another member or the coordinator: not a direct packet.
		if (coordAddr_.valid && from == coordAddr_) return false;
		for (const auto& kv : links_)
			if (kv.first != token && kv.second.up() && kv.second.addr == from) return false;
		return true;
	}

	uint64_t    startMs_ = 0;
	bool        quit_ = false;
	bool        stdinOpen_ = true;
	std::string stdinBuf_;
};

// ── output ──────────────────────────────────────────────────────────────────

void Group::note(const char* color, const char* icon, const std::string& text) {
	scr_.line("  " CLR_BLUE + hhmm() + CLR_RESET " " + color + icon + " " + text + CLR_RESET);
}

void Group::say(const std::string& who, const char* color, const std::string& text) {
	scr_.line("  " CLR_BLUE + hhmm() + CLR_RESET " " + color + CLR_BOLD + who + CLR_RESET ": " + text);
}

void Group::header() {
	std::string where = rep_.viaServer ? "room " + rep_.inviteCode
		: room_ ? "your group" : "group";
	scr_.line("");
	scr_.line(CLR_BOLD "  ── " + where + " · you are " + me_.name +
		" · /help for commands ──" CLR_RESET);
}

std::string Group::nameOf(uint32_t token) const {
	if (token == me_.info.token) return me_.name;
	for (const auto& m : members_)
		if (m.info.token == token) return m.name;
	auto it = links_.find(token);
	return it != links_.end() ? it->second.peer.name : "?";
}

// ── setup ───────────────────────────────────────────────────────────────────

void Group::hostLocally() {
	roomId_ = coordToken_ = me_.info.token;
	room_ = std::make_unique<Room>(roomId_, coordToken_, me_.info.token, me_.info.family);
	room_->addLocal(me_, msNow());
	joined_  = true;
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
			if (decodeGroupMsg(o.data.data(), o.data.size(), g)) dispatchLocal(g);
		} else if (o.to.valid) {
			sock_.sendTo(o.data, o.to);
		}
	}
}

void Group::dispatchLocal(const GroupMsg& g) {
	if (g.type == GroupType::Chat || g.type == GroupType::ChatAck || g.type == GroupType::Bye)
		onChatMsg(g, StunAddress());
	else
		onCoordMsg(g, StunAddress());
}

bool Group::coordReachable() const {
	return room_ || (joined_ && !coordLost_);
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
	if (coordLost_) {
		coordLost_ = false;
		note(CLR_GREEN, "✓", std::string("back in contact with the ") + (rep_.viaServer ? "server" : "host"));
	}
	switch (m.type) {
		case GroupType::Welcome:
			if (!joined_) {
				joined_     = true;
				coordToken_ = m.from;
				roomId_     = m.room;
				if (!local) coordAddr_ = from;
				if (creating_) {
					rep_.inviteCode = encodeRoomCode(roomId_);
					scr_.line("  Room code  : " CLR_GREEN CLR_BOLD + rep_.inviteCode + CLR_RESET);
					scr_.line("  Others join with: nat_check group -S " + opt_.serverAddr +
						" --join " + rep_.inviteCode);
				}
				header();
			}
			break;
		case GroupType::Members:
			if (joined_) applyMembers(m.members);
			break;
		case GroupType::Report:
			for (const auto& gm : members_)
				if (gm.info.token == m.report.member && m.report.member != me_.info.token) {
					rep_.reports[m.report.member] = m.report;
					reportAt_[m.report.member]    = msNow();
				}
			break;
		default:
			break;
	}
}

void Group::applyMembers(const std::vector<GroupMember>& list) {
	std::set<uint32_t> now;
	std::vector<std::string> joinedNow, leftNow;
	for (const auto& gm : list) {
		now.insert(gm.info.token);
		if (gm.info.token == me_.info.token) continue;
		Link* l = link(gm.info.token);
		if (!l || !l->inMembers) {
			Link& nl = l ? *l : addLink(gm);
			nl.peer      = gm;
			nl.inMembers = true;
			joinedNow.push_back(gm.name + " joined (" + natLabel(gm.info) + ")");
		}
	}
	for (auto it = links_.begin(); it != links_.end();) {
		if (it->second.inMembers && !now.count(it->first)) {
			leftNow.push_back(it->second.peer.name + " left");
			for (auto& p : pending_) p.waiting.erase(it->first);
			rep_.reports.erase(it->first);
			reportAt_.erase(it->first);
			if (!it->second.pasted) { it = links_.erase(it); continue; }
			it->second.inMembers = false;
		}
		++it;
	}
	members_ = list;
	const std::string count = " · " + std::to_string(members_.size()) + " in the room";
	for (const auto& t : leftNow) note(CLR_YELLOW, "←", t + count);
	for (const auto& t : joinedNow) note(CLR_CYAN, "→", t + count);
	if (members_.size() <= 1 && !waitingShown_) {
		waitingShown_ = true;
		note(CLR_BLUE, "…", "waiting for others to join");
	}
	if (members_.size() > 1) waitingShown_ = false;
}

MemberReport Group::myReport() const {
	MemberReport mine;
	mine.member = me_.info.token;
	for (const auto& gm : members_) {
		auto it = links_.find(gm.info.token);
		if (it == links_.end()) continue;
		const Link& l = it->second;
		LinkReport lr;
		lr.peer      = gm.info.token;
		lr.inbound   = l.inbound && !l.down;
		lr.outbound  = l.outbound && !l.down;
		lr.measured  = !l.rtts.empty() || !l.inSeen.empty();
		lr.path      = l.path;
		lr.connectMs = l.connectMs;
		std::vector<uint32_t> r(l.rtts.begin(), l.rtts.end());
		fillRttStats(r, lr.stats);
		lr.stats.pingsSent     = std::min<uint32_t>(l.pingSeq, kWindow);
		lr.stats.pongsReceived = static_cast<uint32_t>(l.rtts.size());
		lr.stats.pingsReceived = static_cast<uint32_t>(l.inSeen.size());
		lr.pingsExpected       = l.pingsExpected();
		mine.links.push_back(lr);
	}
	return mine;
}

void Group::sendReport() {
	rep_.reports[me_.info.token] = myReport();
	reportAt_[me_.info.token]    = msNow();
	GroupMsg m;
	m.type   = GroupType::Report;
	m.flags  = kReportRelays;
	m.have   = static_cast<uint8_t>(std::min<size_t>(rep_.reports.size(), 255));
	m.report = rep_.reports[me_.info.token];
	sendToCoord(m);
	// Also straight to every member we reach directly, so relaying keeps
	// working without a coordinator. (A host gets it as the coordinator.)
	m.room = roomId_;
	for (auto& kv : links_) {
		if (!kv.second.up() || kv.first == coordToken_) continue;
		m.from = me_.info.token;
		m.to   = kv.first;
		sock_.sendTo(encodeGroupMsg(m), kv.second.addr);
	}
}

void Group::onMemberReport(const GroupMsg& m, const StunAddress& from) {
	Link* l = link(m.from);
	if (m.to != me_.info.token || !l || !l->inMembers || !(l->addr == from)) return;
	if (m.report.member != m.from) return;
	l->lastHeardMs = msNow();
	canRelay_.insert(m.from);
	rep_.reports[m.from] = m.report;
	reportAt_[m.from]    = msNow();
}

GroupReport Group::status() {
	rep_.reports[me_.info.token] = myReport();
	reportAt_[me_.info.token]    = msNow();
	GroupReport r = rep_;
	r.members = members_;
	const uint64_t now = msNow();
	r.reportAgeMs.clear();
	for (const auto& kv : reportAt_) r.reportAgeMs[kv.first] = now - kv.second;
	size_t have = 0;
	for (const auto& gm : members_) have += r.reports.count(gm.info.token);
	r.complete = have == members_.size();
	r.pairs    = analyzePairs(members_, r.reports);
	for (auto& p : r.pairs) {
		const uint32_t ta = members_[p.a].info.token, tb = members_[p.b].info.token;
		if (ta != me_.info.token && tb != me_.info.token) continue;
		const uint32_t via = relayFor(ta == me_.info.token ? tb : ta);
		p.via = -1;
		for (size_t i = 0; via && i < members_.size(); ++i)
			if (members_[i].info.token == via) p.via = static_cast<int>(i);
	}
	// Pairs still within the punch time are "connecting", not failed. A pair
	// starts punching when its later member joins, as seen from here.
	const uint64_t punchMs = static_cast<uint64_t>(popt_.punchSecs) * 1000;
	r.connecting.assign(r.pairs.size(), false);
	for (size_t i = 0; i < r.pairs.size(); ++i) {
		uint64_t start = startMs_;
		for (size_t m : {r.pairs[i].a, r.pairs[i].b}) {
			const Link* l = link(members_[m].info.token);
			if (l) start = std::max(start, l->createdMs);
		}
		r.connecting[i] = !r.pairs[i].connected() && now - start < punchMs;
	}
	return r;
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
	if (log_)
		for (const auto& t : l.targets)
			*log_ << CLR_BLUE "  target " << m.name << " " << t.addr.str()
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
		if (log_) *log_ << "  first packet from " << l.peer.name << " at " << from.str() << "\n";
	}
	if ((m.flags & kMsgFlagHeard) || m.type != MsgType::Probe) l.outbound = true;
	if (l.both() && !l.announced) {
		l.announced = true;
		l.connectMs = static_cast<int>(msNow() - l.createdMs);
		std::string extra = l.failNoticed ? ", chat now goes direct" : "";
		note(CLR_GREEN, "✓", "direct link to " + l.peer.name + " (" + pathKindId(l.path) + ")" + extra);
	}
	if (l.down) {
		l.down = false;
		note(CLR_GREEN, "✓", "direct link to " + l.peer.name + " is back");
	}

	switch (m.type) {
		case MsgType::Probe:
			// Answer only a peer that hasn't heard us yet (see peer.cpp).
			if (!(m.flags & kMsgFlagHeard)) sendPair(l, MsgType::Probe, from, ++l.probeSeq);
			break;
		case MsgType::Ping:
			l.notePing(m.seq);
			sendPair(l, MsgType::Pong, from, m.seq, m.timeUs);
			break;
		case MsgType::Pong: {
			uint64_t now = nowUs();
			if (m.seq < l.pingSeq && m.timeUs <= now && l.pongSeen.insert(m.seq).second) {
				l.rtts.push_back(static_cast<uint32_t>(std::min<uint64_t>(now - m.timeUs, UINT32_MAX)));
				while (l.rtts.size() > kWindow) l.rtts.pop_front();
				while (!l.pongSeen.empty() && *l.pongSeen.begin() + 4 * kWindow < l.pingSeq)
					l.pongSeen.erase(l.pongSeen.begin());
			}
			break;
		}
		case MsgType::Result:
			break;
	}
}

void Group::tickLinks(uint64_t now) {
	for (auto& kv : links_) {
		Link& l = kv.second;
		if (l.both()) {
			if (now >= l.nextPingMs) {
				sendPair(l, MsgType::Ping, l.addr, l.pingSeq++, nowUs());
				l.nextPingMs = now + kPingMs;
			}
			if (!l.down && now - l.lastHeardMs > kLinkDownMs) {
				l.down = true;
				note(CLR_YELLOW, "!", "lost the direct link to " + l.peer.name);
			}
			continue;
		}
		const bool fast = now < l.createdMs + static_cast<uint64_t>(popt_.punchSecs) * 1000;
		// Past the punch time: shown as "no direct path" in /who and /status
		// only; the chat carries on through the coordinator.
		if (!fast) l.failNoticed = true;
		if (now < l.nextProbeMs) continue;
		if (l.inbound) sendPair(l, MsgType::Probe, l.addr, ++l.probeSeq);
		else for (const auto& t : l.targets) sendPair(l, MsgType::Probe, t.addr, ++l.probeSeq);
		l.nextProbeMs = now + (fast ? kPunchFastMs : kPunchSlowMs);
	}
}

// ── chat ────────────────────────────────────────────────────────────────────

// The member that should carry our chat to `token`: one we reach directly
// that reaches it directly, with the lowest total round trip (the same
// choice /status shows). 0 when there is none.
uint32_t Group::relayFor(uint32_t token) {
	const uint64_t now = msNow();
	std::map<uint32_t, MemberReport> fresh;
	for (const auto& kv : rep_.reports) {
		auto at = reportAt_.find(kv.first);
		if (at != reportAt_.end() && now - at->second <= kStaleMs) fresh[kv.first] = kv.second;
	}
	fresh[me_.info.token] = myReport();
	// Candidates: members that can relay (an older build cannot) and that we
	// reach directly.
	std::vector<GroupMember> cand;
	size_t me = SIZE_MAX, to = SIZE_MAX;
	for (const auto& gm : members_) {
		const uint32_t t = gm.info.token;
		const Link* l = link(t);
		if (t == me_.info.token) me = cand.size();
		else if (t == token) to = cand.size();
		else if (!canRelay_.count(t) || !l || !l->up()) continue;
		cand.push_back(gm);
	}
	if (me == SIZE_MAX || to == SIZE_MAX) return 0;
	for (const auto& p : analyzePairs(cand, fresh)) {
		if (!((p.a == me && p.b == to) || (p.a == to && p.b == me)) || p.via < 0) continue;
		return cand[static_cast<size_t>(p.via)].info.token;
	}
	return 0;
}

// Directly when there is a working link; else through another member that
// reaches both of us; else through the coordinator. `preferCoord` (later
// retries) tries the coordinator before another member.
void Group::sendMember(uint32_t token, GroupMsg m, bool direct, bool preferCoord) {
	m.from = me_.info.token;
	m.to   = token;
	Link* l = link(token);
	if (direct && l && l->up()) {
		sock_.sendTo(encodeGroupMsg(m), l->addr);
		return;
	}
	const uint32_t via = relayFor(token);
	if (via && !(preferCoord && coordReachable()) && via != coordToken_) {
		sendRelay(token, m, via);
		return;
	}
	if (coordReachable()) sendRelay(token, m, 0);
}

// Wraps `m` (already addressed to `token`) in a Relay, through member
// `viaMember`, or through the coordinator when 0.
void Group::sendRelay(uint32_t token, const GroupMsg& m, uint32_t viaMember) {
	GroupMsg r;
	r.type        = GroupType::Relay;
	r.relayTarget = token;
	GroupMsg inner = m;
	inner.from     = me_.info.token;
	inner.to       = token;
	r.relayData    = encodeGroupMsg(inner);
	const Link* l  = viaMember ? link(viaMember) : nullptr;
	if (l && l->up()) {
		r.from = me_.info.token;
		r.to   = viaMember;
		r.room = roomId_;
		sock_.sendTo(encodeGroupMsg(r), l->addr);
	} else if (coordReachable()) {
		sendToCoord(r);
	}
}

// Another member asks us to pass a chat message on to a member it cannot
// reach. Only whole chat messages from that member itself, to a member we
// reach directly; never passed on a second time.
void Group::onMemberRelay(const GroupMsg& m, const StunAddress& from) {
	Link* src = link(m.from);
	Link* dst = link(m.relayTarget);
	if (m.to != me_.info.token || !src || !src->up() || !(src->addr == from)) return;
	if (!dst || !dst->up() || m.relayTarget == m.from) return;
	GroupMsg inner;
	if (!decodeGroupMsg(m.relayData.data(), m.relayData.size(), inner)) return;
	if (inner.type != GroupType::Chat && inner.type != GroupType::ChatAck &&
		inner.type != GroupType::Bye) return;
	if (inner.from != m.from || inner.to != m.relayTarget) return;
	src->lastHeardMs = msNow();
	sock_.sendTo(m.relayData, dst->addr);
}

std::string Group::routeText(uint32_t token) {
	if (uint32_t via = relayFor(token)) return "chat via " + nameOf(via);
	if (coordReachable()) return std::string("chat via the ") + (rep_.viaServer ? "server" : "host");
	return "no route for chat";
}

void Group::onChatMsg(const GroupMsg& m, const StunAddress& from) {
	if (m.to != me_.info.token) return;
	bool member = false;
	for (const auto& gm : members_) member = member || gm.info.token == m.from;
	Link* l = link(m.from);
	if (!member && !l) return;
	// Answer the way it came: directly, through the member that relayed
	// it, or through the coordinator.
	const bool direct = l && from.valid && l->addr == from;
	if (direct) l->lastHeardMs = msNow();
	uint32_t hop = 0; // relaying member
	if (!direct && from.valid && !(coordAddr_.valid && from == coordAddr_))
		for (const auto& kv : links_)
			if (kv.first != m.from && kv.second.up() && kv.second.addr == from) hop = kv.first;
	auto reply = [&](GroupMsg r) {
		r.from = me_.info.token;
		r.to   = m.from;
		if (direct) sendMember(m.from, r, true);
		else sendRelay(m.from, r, hop);
	};

	switch (m.type) {
		case GroupType::Chat: {
			GroupMsg ack;
			ack.type   = GroupType::ChatAck;
			ack.chatId = m.chatId;
			reply(ack);
			if (seenChat_.insert({m.from, m.chatId}).second && !m.text.empty())
				say(nameOf(m.from), CLR_CYAN, sanitizeText(m.text));
			break;
		}
		case GroupType::ChatAck:
			for (auto& p : pending_)
				if (p.id == m.chatId) p.waiting.erase(m.from);
			break;
		case GroupType::Bye:
			// The coordinator's member list says "left"; without a coordinator
			// this is the only notice.
			if (!coordReachable() && l && l->inMembers) {
				note(CLR_YELLOW, "←", l->peer.name + " left");
				for (auto& p : pending_) p.waiting.erase(m.from);
				links_.erase(m.from);
				members_.erase(std::remove_if(members_.begin(), members_.end(),
					[&](const GroupMember& g) { return g.info.token == m.from; }), members_.end());
			}
			break;
		default:
			break;
	}
}

void Group::tickChat(uint64_t now) {
	for (auto it = pending_.begin(); it != pending_.end();) {
		Pending& p = *it;
		if (p.waiting.empty()) { it = pending_.erase(it); continue; }
		if (now >= p.nextMs) {
			if (p.tries >= kChatTries) {
				std::vector<std::string> who;
				for (uint32_t t : p.waiting) who.push_back(nameOf(t));
				note(CLR_RED, "✗", "\"" + (p.text.size() > 30 ? p.text.substr(0, 27) + "..." : p.text) +
					"\" did not reach " + joinList(who));
				it = pending_.erase(it);
				continue;
			}
			for (uint32_t t : p.waiting) {
				GroupMsg c;
				c.type   = GroupType::Chat;
				c.chatId = p.id;
				c.text   = p.text;
				sendMember(t, c, true, p.tries >= 3);
			}
			++p.tries;
			p.nextMs = now + kChatRetryMs;
		}
		++it;
	}
}

void Group::onInput(const std::string& raw) {
	std::string line = sanitizeText(raw);
	auto start = line.find_first_not_of(' ');
	if (start == std::string::npos) return;
	line = line.substr(start);

	if (line[0] == '/') { command(line); return; }

	// The host without a server pastes a joiner's code to let it in.
	if (looksLikePeerCode(line) && room_) {
		PeerInfo p;
		std::string err;
		if (!decodePeerCode(line, p, err)) { note(CLR_RED, "✗", err); return; }
		if (p.token == me_.info.token || p.groupHost) {
			note(CLR_RED, "✗", "that is a group code — paste the code a joiner printed");
			return;
		}
		if (p.family != me_.info.family) {
			note(CLR_RED, "✗", "that member uses the other IP version (-4 / -6)");
			return;
		}
		if (link(p.token)) { note(CLR_BLUE, "·", "already known"); return; }
		GroupMember gm;
		gm.info = p;
		gm.name = "joiner";
		addLink(gm).pasted = true;
		note(CLR_BLUE, "·", "letting that member in — it appears once its hello gets through");
		return;
	}

	say("you", CLR_GREEN, line);
	Pending p;
	p.id   = ++chatId_;
	p.text = line;
	for (const auto& gm : members_)
		if (gm.info.token != me_.info.token) p.waiting.insert(gm.info.token);
	if (p.waiting.empty()) {
		note(CLR_YELLOW, "·", "nobody else is here yet");
		return;
	}
	pending_.push_back(p);
	tickChat(msNow());
}

void Group::command(const std::string& line) {
	std::string cmd = line.substr(0, line.find(' '));
	for (auto& c : cmd) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
	if (cmd == "/quit" || cmd == "/exit" || cmd == "/q") {
		quit_ = true;
	} else if (cmd == "/status") {
		std::ostringstream os;
		printGroupStatus(os, status());
		scr_.lines(os.str());
	} else if (cmd == "/who") {
		for (const auto& gm : members_) {
			std::string state;
			if (gm.info.token == me_.info.token) {
				state = CLR_CYAN "you" CLR_RESET;
			} else if (const Link* l = link(gm.info.token)) {
				const int64_t rtt = l->rttAvgUs();
				state = l->up() ? CLR_GREEN "direct" CLR_RESET + std::string(rtt >= 0 ? ", " + fmtMs(rtt) : "")
					: l->down ? CLR_YELLOW "link lost" CLR_RESET ", " + routeText(gm.info.token)
					: l->failNoticed ? CLR_RED "no direct path" CLR_RESET ", " + routeText(gm.info.token)
					: CLR_BLUE "connecting..." CLR_RESET;
			}
			scr_.line("    " + pad(gm.name, 17) + pad(natLabel(gm.info), 24) + state);
		}
	} else {
		if (cmd != "/help") note(CLR_YELLOW, "?", "unknown command " + cmd);
		scr_.line("    /status   paths, RTT, jitter and loss between everyone (only you see it)");
		scr_.line("    /who      who is here and how you reach them");
		scr_.line("    /quit     leave (also Ctrl-C, or Ctrl-D on an empty line)");
		scr_.line("    Anything else is sent to everyone as plain text (not encrypted).");
		if (room_) scr_.line("    Paste a joiner's NC1- code to let it in through your NAT.");
	}
}

// ── I/O ─────────────────────────────────────────────────────────────────────

void Group::onDatagram(const uint8_t* buf, ssize_t n, const StunAddress& from) {
	if (n <= 0) return;
	PeerMsg pm;
	if (decodeMsg(buf, static_cast<size_t>(n), pm)) {
		if (!testDropped(pm.from, from)) onPairMsg(pm, from);
		return;
	}
	GroupMsg gm;
	if (!decodeGroupMsg(buf, static_cast<size_t>(n), gm)) return; // STUN etc.
	if (testDropped(gm.from, from)) return;
	switch (gm.type) {
		case GroupType::Chat:
		case GroupType::ChatAck:
			onChatMsg(gm, from);
			return;
		case GroupType::Bye:
			// To a host this is both "left the chat" and "left the room".
			if (room_ && gm.to == me_.info.token) route(room_->onMessage(gm, from, msNow()));
			else onChatMsg(gm, from);
			return;
		case GroupType::Hello:
		case GroupType::Start:
		case GroupType::Report:
		case GroupType::Relay:
			if (gm.type == GroupType::Report && (gm.flags & kReportRelays) &&
				gm.report.member == gm.from && gm.from != coordToken_)
				canRelay_.insert(gm.from);
			if (room_ && gm.to == me_.info.token) {
				route(room_->onMessage(gm, from, msNow()));
				return;
			}
			if (gm.type == GroupType::Relay) { onMemberRelay(gm, from); return; }
			if (gm.type == GroupType::Report && gm.from != coordToken_) {
				onMemberReport(gm, from);
				return;
			}
			break;
		default:
			break;
	}
	onCoordMsg(gm, from);
}

void Group::drainLog() {
	if (log_ != &logBuf_) return;
	std::string s = logBuf_.str();
	size_t end = s.rfind('\n');
	if (end == std::string::npos) return;
	scr_.lines(s.substr(0, end));
	logBuf_.str(s.substr(end + 1));
	logBuf_.seekp(0, std::ios::end);
}

void Group::pump(int waitMs) {
	pollfd fds[2] = {{sock_.fd(), POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
	int r = ::poll(fds, stdinOpen_ ? 2 : 1, std::max(waitMs, 0));
	if (r <= 0) return;
	if (fds[0].revents & (POLLIN | POLLERR)) { // reading also clears ICMP errors
		uint8_t buf[1500];
		for (int i = 0; i < 64; ++i) {
			StunAddress from;
			ssize_t n = sock_.recvFrom(buf, sizeof(buf), 0, from);
			if (n < 0) break;
			onDatagram(buf, n, from);
		}
	}
	if (stdinOpen_ && (fds[1].revents & (POLLIN | POLLHUP))) {
		char cbuf[512];
		ssize_t n = ::read(STDIN_FILENO, cbuf, sizeof(cbuf));
		if (n <= 0) {
			stdinOpen_ = false;
			if (!opt_.durationSecs) quit_ = true;
			return;
		}
		std::vector<std::string> lines;
		if (scr_.interactive()) {
			bool q = false;
			if (scr_.editor().feed(cbuf, static_cast<size_t>(n), lines, q)) scr_.redraw();
			if (q) quit_ = true;
		} else {
			stdinBuf_.append(cbuf, static_cast<size_t>(n));
			size_t nl;
			while ((nl = stdinBuf_.find('\n')) != std::string::npos) {
				std::string l = stdinBuf_.substr(0, nl);
				if (!l.empty() && l.back() == '\r') l.pop_back();
				lines.push_back(l);
				stdinBuf_.erase(0, nl + 1);
			}
		}
		for (const auto& l : lines) {
			if (quit_) break;
			onInput(l);
		}
	}
}

// ── main loop ───────────────────────────────────────────────────────────────

void Group::run() {
	const uint64_t t0 = msNow();
	startMs_ = t0;
	uint64_t nextHello = t0, nextReport = t0 + kReportMs, nextTick = t0;
	bool hinted = false;

	if (room_) {
		header();
		applyMembers(members_);
	}
	scr_.redraw();

	gStop = 0;
	auto oldInt  = std::signal(SIGINT, onSignal);
	auto oldTerm = std::signal(SIGTERM, onSignal);
	struct Restore {
		void (*i)(int);
		void (*t)(int);
		~Restore() { std::signal(SIGINT, i); std::signal(SIGTERM, t); }
	} restore{oldInt, oldTerm};

	const uint64_t until = opt_.durationSecs ? t0 + static_cast<uint64_t>(opt_.durationSecs) * 1000 : 0;
	while (!quit_ && !gStop) {
		const uint64_t now = msNow();
		if (until && now >= until) break;

		if (room_) {
			if (now >= nextTick) { route(room_->tick(now)); nextTick = now + kRoomTickMs; }
		} else {
			if (now >= nextHello) {
				sendHello();
				nextHello = now + (joined_ ? kHelloMs : 500);
			}
			if (!joined_ && !hinted && now - t0 > 8000) {
				hinted = true;
				if (rep_.viaServer)
					throw std::runtime_error("no answer from the server at " + opt_.serverAddr +
						" — is `nat_check serve` running there, and is UDP open?");
				note(CLR_YELLOW, "!", "not in yet. If the host is behind a strict NAT, send it your code:");
				scr_.line("    " + rep_.myCode);
			}
			if (joined_ && !coordLost_ && now - lastCoordMs_ > kCoordLostMs) {
				coordLost_ = true;
				note(CLR_YELLOW, "!", std::string("lost contact with the ") +
					(rep_.viaServer ? "server" : "host") +
					": nobody new can join, chat over direct links goes on");
			}
		}
		if (joined_ && now >= nextReport) { sendReport(); nextReport = now + kReportMs; }
		tickLinks(now);
		tickChat(now);
		pump(50);
		drainLog();
	}

	// Say goodbye: to every member directly, and to the coordinator.
	for (int i = 0; i < 2; ++i) {
		GroupMsg bye;
		bye.type = GroupType::Bye;
		for (const auto& gm : members_)
			if (gm.info.token != me_.info.token) sendMember(gm.info.token, bye, true);
		if (!room_ && joined_) sendToCoord(bye);
	}
	scr_.clearInput();
	note(CLR_BLUE, "·", "you left");
}

} // namespace

// ── setup ───────────────────────────────────────────────────────────────────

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
	me.name = sanitizeName(opt.name.empty() ? defaultName() : opt.name);
	if (me.name.empty()) me.name = "member";
	me.info.family = popt.family;
	me.info.token  = randomToken();
	rep.myToken    = me.info.token;

	if (popt.detect) {
		ui << "  NAT type   : " << (popt.log ? "detecting...\n" : "") << std::flush;
		DetectOptions d;
		d.family       = popt.family;
		d.extraServers = popt.extraServers;
		d.timing       = popt.timing;
		d.log          = popt.log;
		rep.detect     = checkNat(d);
		rep.detectRan  = true;
		me.info.natType = rep.detect.type;
		if (popt.log) ui << "  NAT type   : ";
		ui << natTypeColor(rep.detect.type) << CLR_BOLD << natTypeName(rep.detect.type)
			<< CLR_RESET "\n";
		if (rep.detect.type == NatType::UdpBlocked)
			throw std::runtime_error("UDP is blocked on this network — direct links cannot work");
	}

	UdpSocket sock(popt.family);
	sock.bind(popt.localPort);
	me.info.localAddr = localOutboundAddr(popt.family, sock.localPort());
	StunAddress keepalive;
	discoverMapping(sock, popt, me.info, keepalive);
	if (me.info.symmetricMapping)
		ui << CLR_YELLOW "  This network changes your public port per destination (symmetric);\n"
			"  direct links to strict NATs may fail." CLR_RESET "\n";
	rep.myCode = encodePeerCode(me.info);

	if (rep.host && rep.viaServer) {
		ui << "  Opening a room on " << opt.serverAddr << "...\n";
	} else if (rep.host) {
		PeerInfo inv = me.info;
		inv.groupHost  = true;
		rep.inviteCode = encodePeerCode(inv);
		ui << "  Group code : " CLR_GREEN CLR_BOLD << rep.inviteCode << CLR_RESET "\n"
			<< "  Others join with: nat_check group --join <group code>\n";
		const bool open = me.info.natType == NatType::OpenInternet || me.info.natType == NatType::FullCone;
		if (!open)
			ui << CLR_YELLOW "  Your NAT may be strict: if someone can't get in, paste their code\n"
				"  here to let them in. (With a server, -S, nobody has to.)" CLR_RESET "\n";
	} else if (rep.viaServer) {
		rep.inviteCode = encodeRoomCode(room);
		ui << "  Joining room " << rep.inviteCode << " on " << opt.serverAddr << "...\n";
	} else {
		ui << "  Joining the host...\n";
	}
	ui << std::flush;

	// The chat screen: when input and output are both the terminal.
	const int uiFd = popt.ui == &std::cerr ? STDERR_FILENO : STDOUT_FILENO;
	RawTerminal raw(isatty(uiFd) ? STDIN_FILENO : -1);
	Screen screen(ui, uiFd, raw.active());

	Group g(opt, sock, rep, me, screen);
	if (rep.host && rep.viaServer) g.useServer(server, 0);
	else if (rep.host)             g.hostLocally();
	else if (rep.viaServer)        g.useServer(server, room);
	else                           g.joinHost(hostInfo);
	g.run();
	return g.status();
}

// ── status ──────────────────────────────────────────────────────────────────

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

void printGroupStatus(std::ostream& os, const GroupReport& r) {
	os << "\n" CLR_BOLD "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
		"  Status\n"
		"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" CLR_RESET "\n";
	const size_t n = r.members.size();
	for (size_t i = 0; i < n; ++i) {
		const auto& m = r.members[i];
		os << "  " CLR_BOLD << label(i) << CLR_RESET "  " << pad(m.name, 17)
			<< pad(m.info.publicAddr.str(), 24) << natLabel(m.info)
			<< (m.info.token == r.myToken ? CLR_CYAN "  (you)" CLR_RESET : "") << "\n";
	}
	if (n < 2) {
		os << "\n  Nobody else is here yet.\n\n";
		return;
	}

	constexpr size_t kCell = 10;
	os << "\n" CLR_BOLD "  Round trip" CLR_RESET " (row's pings to column, last minute)\n     ";
	for (size_t j = 0; j < n; ++j) os << CLR_BOLD << rpad(label(j), kCell) << CLR_RESET;
	os << "\n";
	for (size_t i = 0; i < n; ++i) {
		os << "    " CLR_BOLD << label(i) << CLR_RESET;
		for (size_t j = 0; j < n; ++j) {
			std::string cell;
			const char* color = "";
			if (i == j) {
				cell = "—";
			} else if (const PairResult* p = pairOf(r, i, j)) {
				int64_t rtt = i < j ? p->rttAbUs : p->rttBaUs;
				const size_t pi = static_cast<size_t>(p - r.pairs.data());
				if (pi < r.connecting.size() && r.connecting[pi]) { cell = "..."; color = CLR_BLUE; }
				else if (p->connected() && rtt >= 0) { cell = fmtMs(rtt); color = CLR_GREEN; }
				else if (p->connected())        { cell = "✓";        color = CLR_GREEN; }
				else if (p->aToB || p->bToA)    { cell = "1-way";    color = CLR_YELLOW; }
				else                            { cell = "✗";        color = CLR_RED; }
			}
			os << color << rpad(cell, kCell) << (*color ? CLR_RESET : "");
		}
		os << "\n";
	}

	os << "\n" CLR_BOLD "  Pairs" CLR_RESET "\n";
	size_t ok = 0;
	for (size_t pi = 0; pi < r.pairs.size(); ++pi) {
		const PairResult& p = r.pairs[pi];
		const bool connecting = pi < r.connecting.size() && r.connecting[pi];
		const std::string A = label(p.a), B = label(p.b);
		os << "    " << A << " ↔ " << B << "  ";
		if (connecting) {
			os << CLR_BLUE "connecting..." CLR_RESET;
		} else if (p.connected()) {
			++ok;
			os << CLR_GREEN "works   " CLR_RESET << pad(pathKindId(p.path), 15);
			int64_t rtt = p.rttAbUs >= 0 ? p.rttAbUs : p.rttBaUs;
			if (rtt >= 0) os << "RTT " << fmtMs(rtt);
			if (p.jitterUs >= 0) os << ", jitter " << fmtMs(p.jitterUs);
			if (p.lossAbPct >= 0 || p.lossBaPct >= 0) {
				auto pct = [](int v) { return v >= 0 ? std::to_string(v) + "%" : std::string("?"); };
				os << ", loss " << A << "→" << B << " " << pct(p.lossAbPct) << "  "
					<< B << "→" << A << " " << pct(p.lossBaPct);
			}
		} else if (p.aToB || p.bToA) {
			os << CLR_YELLOW "one-way " CLR_RESET << (p.aToB ? A + " → " + B : B + " → " + A) << " only";
		} else {
			os << CLR_RED "no path " CLR_RESET << "(predicted " << p2pVerdictName(p.prediction.verdict) << ")";
		}
		if (!p.connected() && !connecting)
			os << CLR_YELLOW "; chat via " << (p.via >= 0 ? label(static_cast<size_t>(p.via))
				: r.viaServer ? std::string("the server") : std::string("the host")) << CLR_RESET;
		os << "\n";
	}

	std::vector<std::string> stale, missing;
	for (size_t i = 0; i < n; ++i) {
		uint32_t t = r.members[i].info.token;
		auto age = r.reportAgeMs.find(t);
		if (!r.reports.count(t)) missing.push_back(label(i));
		else if (age != r.reportAgeMs.end() && age->second > kStaleMs)
			stale.push_back(label(i) + " " + std::to_string(age->second / 1000) + " s");
	}
	os << "\n  " CLR_BOLD "Direct paths:" CLR_RESET " "
		<< (ok == r.pairs.size() ? CLR_GREEN : ok ? CLR_YELLOW : CLR_RED)
		<< ok << " of " << r.pairs.size() << " pairs" CLR_RESET;
	const size_t trying = static_cast<size_t>(std::count(r.connecting.begin(), r.connecting.end(), true));
	if (trying) os << CLR_BLUE ", " << trying << " still connecting" CLR_RESET;
	os << "\n";
	if (!missing.empty())
		os << CLR_YELLOW "  No results yet from " << joinList(missing)
			<< "; those pairs show only the other side." CLR_RESET "\n";
	if (!stale.empty())
		os << CLR_YELLOW "  Older results: " << joinList(stale) << " old." CLR_RESET "\n";
	os << "\n";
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
		const size_t pi = static_cast<size_t>(&p - r.pairs.data());
		j.key("connecting").value(pi < r.connecting.size() && r.connecting[pi]);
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
