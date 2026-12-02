#include "peer.hpp"

#include "colors.hpp"
#include "group_proto.hpp"
#include "json.hpp"
#include "output.hpp"
#include "udp_socket.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>

#include <poll.h>
#include <unistd.h>

using Clock = std::chrono::steady_clock;

uint64_t nowUs() {
	return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
		Clock::now().time_since_epoch()).count());
}

uint32_t randomToken() {
	std::random_device rd;
	uint32_t t = 0;
	while (t == 0) t = (static_cast<uint32_t>(rd()) << 16) ^ static_cast<uint32_t>(rd());
	return t;
}

namespace {

std::string ms(uint32_t us) {
	std::ostringstream os;
	os << std::fixed << std::setprecision(1) << us / 1000.0 << " ms";
	return os.str();
}

} // namespace

// Ask STUN servers with distinct IPs, one after another, for this socket's
// mapping. Sequential on purpose: on a Symmetric NAT the difference between
// the two mapped ports predicts the port the NAT will pick next (for the peer).
void discoverMapping(UdpSocket& sock, const PeerOptions& opt, PeerInfo& me,
		StunAddress& keepalive) {
	std::vector<StunServer> cands = opt.extraServers;
	for (const auto& s : defaultServers(opt.family).mapping) cands.push_back(s);
	std::vector<std::string> hosts;
	for (const auto& c : cands) hosts.push_back(c.host);
	std::vector<std::string> ips = resolveHosts(hosts, opt.family);

	std::set<std::string> usedIps;
	std::vector<StunAddress> mapped;
	for (size_t i = 0; i < cands.size() && mapped.size() < 2; ++i) {
		if (ips[i].empty() || !usedIps.insert(ips[i]).second) continue;
		StunAddress srv(ips[i], cands[i].port);
		StunTransaction t = runTransaction(sock, cands[i].host, srv, 0, opt.timing, opt.log);
		if (!t.answered || !t.resp.mappedAddress.valid) continue;
		mapped.push_back(t.resp.mappedAddress);
		keepalive = srv;
	}
	if (mapped.empty())
		throw std::runtime_error("no STUN server answered — UDP looks blocked on this network");

	me.publicAddr = mapped.back();
	if (mapped.size() == 2) {
		me.symmetricMapping = mapped[0] != mapped[1];
		me.portDelta = static_cast<int16_t>(
			static_cast<int>(mapped[1].port) - static_cast<int>(mapped[0].port));
	} else if (opt.ui) {
		*opt.ui << CLR_YELLOW "  ⚠ Only one STUN server answered; can't tell if this "
			"socket's mapping is symmetric\n" CLR_RESET;
	}
	if (!me.symmetricMapping) me.portDelta = 0;
}

namespace {

class Session {
public:
	Session(const PeerOptions& opt, UdpSocket& sock, PeerReport& rep)
		: opt_(opt), sock_(sock), rep_(rep) {}

	// Wait for the peer's code on stdin (or a probe from the peer, which makes
	// the code unnecessary). Keeps the NAT mapping alive meanwhile.
	void waitForPeer(const StunAddress& keepalive);
	void punch();
	void measure();

private:
	void send(MsgType type, const StunAddress& to, uint32_t seq = 0, uint64_t t = 0);
	// Handles one datagram. Returns the decoded message type, or 0 when it was
	// not for us.
	int handle(const uint8_t* buf, ssize_t n, const StunAddress& from);
	void sendResult(const StunAddress& to);
	void learnPeer(const PeerMsg& m, const StunAddress& from);

	const PeerOptions& opt_;
	UdpSocket&         sock_;
	PeerReport&        rep_;
	std::vector<PunchTarget> targets_;
	uint32_t           probeSeq_ = 0;
	uint64_t           punchStartUs_ = 0;
	bool               pingsDone_ = false;
	std::set<uint32_t> pongSeen_, pingSeen_;
	std::vector<uint32_t> rtts_;
};

void Session::send(MsgType type, const StunAddress& to, uint32_t seq, uint64_t t) {
	PeerMsg m;
	m.type    = type;
	m.from    = rep_.me.token;
	m.to      = rep_.peer.token;
	m.flags   = rep_.inbound ? kMsgFlagHeard : 0;
	m.natType = static_cast<uint8_t>(rep_.me.natType);
	m.seq     = seq;
	m.timeUs  = t;
	sock_.sendTo(encodeMsg(m), to);
}

void Session::sendResult(const StunAddress& to) {
	PeerMsg m;
	m.type  = MsgType::Result;
	m.from  = rep_.me.token;
	m.to    = rep_.peer.token;
	m.flags = kMsgFlagHeard;
	m.stats = rep_.mine;
	sock_.sendTo(encodeMsg(m), to);
}

void Session::learnPeer(const PeerMsg& m, const StunAddress& from) {
	if (rep_.havePeer) return;
	rep_.havePeer = true;
	rep_.peer.family     = rep_.me.family;
	rep_.peer.token      = m.from;
	rep_.peer.publicAddr = from;
	if (m.natType <= static_cast<uint8_t>(NatType::Symmetric))
		rep_.peer.natType = static_cast<NatType>(m.natType);
}

int Session::handle(const uint8_t* buf, ssize_t n, const StunAddress& from) {
	PeerMsg m;
	if (n <= 0 || !decodeMsg(buf, static_cast<size_t>(n), m)) return 0; // STUN etc.
	if (m.to != rep_.me.token) return 0;
	if (rep_.havePeer && m.from != rep_.peer.token) return 0;
	if (!rep_.havePeer) {
		if (m.type != MsgType::Probe) return 0;
		learnPeer(m, from);
	}

	if (!rep_.inbound) {
		rep_.inbound  = true;
		rep_.peerAddr = from;
		rep_.path     = "peer-reflexive";
		for (const auto& t : targets_)
			if (t.addr == from) rep_.path = t.kind;
		if (opt_.log)
			*opt_.log << CLR_GREEN "  ✓ First packet from peer at " << from.str()
				<< " (" << rep_.path << ")\n" CLR_RESET;
	}
	// Anything but a bare probe means the peer has already heard from us.
	if ((m.flags & kMsgFlagHeard) || m.type != MsgType::Probe) {
		if (!rep_.outbound && opt_.log)
			*opt_.log << CLR_GREEN "  ✓ Peer confirms our packets reach it\n" CLR_RESET;
		rep_.outbound = true;
	}
	if (rep_.outbound && rep_.connectMs < 0 && punchStartUs_)
		rep_.connectMs = static_cast<int>((nowUs() - punchStartUs_) / 1000);

	switch (m.type) {
		case MsgType::Probe:
			// Answer only a peer that hasn't heard us yet: our reply carries
			// the heard flag, so it stops there. Answering every probe would
			// bounce probes back and forth as fast as the link allows.
			if (!(m.flags & kMsgFlagHeard)) send(MsgType::Probe, from, ++probeSeq_);
			break;
		case MsgType::Ping:
			if (pingSeen_.insert(m.seq).second) ++rep_.mine.pingsReceived;
			send(MsgType::Pong, from, m.seq, m.timeUs);
			break;
		case MsgType::Pong: {
			uint64_t now = nowUs();
			if (m.seq < static_cast<uint32_t>(opt_.pings) && m.timeUs <= now &&
				pongSeen_.insert(m.seq).second) {
				rtts_.push_back(static_cast<uint32_t>(std::min<uint64_t>(now - m.timeUs, UINT32_MAX)));
				++rep_.mine.pongsReceived;
			}
			break;
		}
		case MsgType::Result:
			rep_.theirs    = m.stats;
			rep_.gotTheirs = true;
			if (pingsDone_) sendResult(from);
			break;
	}
	return static_cast<int>(m.type);
}

void Session::waitForPeer(const StunAddress& keepalive) {
	std::ostream& ui = *opt_.ui;
	if (!opt_.peerCode.empty()) {
		std::string err;
		if (!decodePeerCode(opt_.peerCode, rep_.peer, err))
			throw std::runtime_error("--code: " + err);
		if (rep_.peer.groupHost)
			throw std::runtime_error("--code: that is a group code — use 'nat_check group --join'");
		rep_.havePeer = rep_.peerFromCode = true;
		return;
	}

	const bool tty = isatty(STDIN_FILENO);
	bool stdinOpen = true;
	std::string line;
	ui << CLR_BOLD "  Paste the peer's code and press Enter" CLR_RESET
		<< " (or wait — if the peer can reach you, no paste is needed)\n  > " << std::flush;

	auto nextKeepalive = Clock::now() + std::chrono::seconds(15);
	auto giveUp = Clock::now() + std::chrono::seconds(opt_.punchSecs + 600);
	uint8_t buf[1500];
	for (;;) {
		if (Clock::now() > giveUp)
			throw std::runtime_error("gave up waiting for the peer's code");

		pollfd fds[2] = {{sock_.fd(), POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
		int wait = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
			nextKeepalive - Clock::now()).count());
		int r = ::poll(fds, stdinOpen ? 2 : 1, std::max(wait, 0));

		if (Clock::now() >= nextKeepalive) {
			// Refresh the NAT mapping; many NATs drop idle UDP mappings in 30 s.
			uint8_t tx[12];
			makeTxId(tx);
			StunMessage msg(STUN_BINDING_REQUEST, tx);
			sock_.sendTo(msg.data, keepalive);
			nextKeepalive = Clock::now() + std::chrono::seconds(15);
			if (opt_.log) *opt_.log << CLR_BLUE "  (keepalive → " << keepalive.str() << ")\n" CLR_RESET;
		}
		if (r <= 0) continue;

		if (fds[0].revents & (POLLIN | POLLERR)) { // reading also clears ICMP errors
			StunAddress from;
			ssize_t n = sock_.recvFrom(buf, sizeof(buf), 0, from);
			if (handle(buf, n, from) && rep_.havePeer) {
				ui << "\n" CLR_GREEN "  ✓ The peer reached us first (from " << from.str()
					<< ") — no code needed on this side." CLR_RESET "\n";
				return;
			}
		}
		if (stdinOpen && (fds[1].revents & (POLLIN | POLLHUP))) {
			char cbuf[512];
			ssize_t n = ::read(STDIN_FILENO, cbuf, sizeof(cbuf));
			if (n <= 0) {
				stdinOpen = false;
				if (!tty)
					ui << "\n  (stdin closed — waiting up to " << opt_.punchSecs
						<< " s for the peer to reach us)\n";
				giveUp = Clock::now() + std::chrono::seconds(opt_.punchSecs);
				continue;
			}
			line.append(cbuf, static_cast<size_t>(n));
			size_t nl;
			while ((nl = line.find('\n')) != std::string::npos) {
				std::string one = line.substr(0, nl);
				line.erase(0, nl + 1);
				if (one.find_first_not_of(" \t\r") == std::string::npos) {
					ui << "  > " << std::flush;
					continue;
				}
				std::string err;
				PeerInfo p;
				if (!decodePeerCode(one, p, err)) {
					ui << CLR_RED "  ✗ " << err << CLR_RESET "\n  > " << std::flush;
					continue;
				}
				if (p.groupHost) {
					ui << CLR_RED "  ✗ That is a group code — use 'nat_check group --join'.\n" CLR_RESET "  > " << std::flush;
					continue;
				}
				if (p.token == rep_.me.token) {
					ui << CLR_RED "  ✗ That is your own code — paste the other side's.\n" CLR_RESET "  > " << std::flush;
					continue;
				}
				rep_.peer = p;
				rep_.havePeer = rep_.peerFromCode = true;
				return;
			}
		}
	}
}

void Session::punch() {
	std::ostream& ui = *opt_.ui;
	if (rep_.peerFromCode && rep_.peer.family != rep_.me.family)
		throw std::runtime_error(std::string("the peer is using ") +
			(rep_.peer.family == AF_INET6 ? "IPv6 (-6)" : "IPv4") + " — both sides must use the same");

	rep_.prediction = predictP2P(rep_.me, rep_.peer);
	int spray = opt_.spray >= 0 ? opt_.spray : (rep_.peer.symmetricMapping ? 16 : 0);
	targets_ = buildTargets(rep_.me, rep_.peer, spray, opt_.allowLan);
	rep_.targets = static_cast<int>(targets_.size());

	ui << "\n" CLR_BOLD "  Peer" CLR_RESET "       : " << rep_.peer.publicAddr.str()
		<< "  (" << natTypeName(rep_.peer.natType)
		<< (rep_.peer.symmetricMapping ? ", symmetric mapping" : "") << ")\n";
	ui << CLR_BOLD "  Prediction" CLR_RESET " : " << p2pVerdictName(rep_.prediction.verdict)
		<< " — " << rep_.prediction.reason << "\n";
	ui << "\n  Hole punching (" << targets_.size() << " target"
		<< (targets_.size() == 1 ? "" : "s") << ", up to " << opt_.punchSecs << " s)..." << std::endl;
	if (opt_.log)
		for (const auto& t : targets_)
			*opt_.log << CLR_BLUE "  target " << t.addr.str() << " (" << t.kind << ")\n" CLR_RESET;

	punchStartUs_ = nowUs();
	const auto deadline = Clock::now() + std::chrono::seconds(opt_.punchSecs);
	auto nextRound = Clock::now();
	auto nextDot   = Clock::now() + std::chrono::seconds(5);
	uint8_t buf[1500];

	while (!(rep_.inbound && rep_.outbound) && Clock::now() < deadline) {
		auto now = Clock::now();
		if (now >= nextRound) {
			if (rep_.inbound) {
				send(MsgType::Probe, rep_.peerAddr, ++probeSeq_);
			} else {
				for (const auto& t : targets_) send(MsgType::Probe, t.addr, ++probeSeq_);
			}
			nextRound = now + std::chrono::milliseconds(200);
		}
		if (now >= nextDot) {
			ui << "  ... still trying (" << std::chrono::duration_cast<std::chrono::seconds>(
				deadline - now).count() << " s left; is the peer running too?)\n" << std::flush;
			nextDot = now + std::chrono::seconds(5);
		}
		StunAddress from;
		int wait = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
			nextRound - Clock::now()).count());
		ssize_t n = sock_.recvFrom(buf, sizeof(buf), std::max(wait, 0), from);
		if (n > 0) handle(buf, n, from);
	}

	// Make sure the peer hears that we hear it, even if it stopped sending
	// probes once it was satisfied.
	if (rep_.inbound)
		for (int i = 0; i < 3; ++i) send(MsgType::Probe, rep_.peerAddr, ++probeSeq_);
}

void Session::measure() {
	std::ostream& ui = *opt_.ui;
	ui << "  Measuring: " << opt_.pings << " pings every " << opt_.intervalMs << " ms..." << std::endl;

	const auto interval = std::chrono::milliseconds(opt_.intervalMs);
	auto nextPing  = Clock::now();
	auto lastPing  = Clock::now();
	auto nextResult = Clock::now();
	// The peer may have connected (and start pinging) a little later than us;
	// stay until we have its results, but not forever.
	const auto hardStop = Clock::now() + interval * opt_.pings + std::chrono::seconds(15);
	uint8_t buf[1500];

	while (Clock::now() < hardStop) {
		auto now = Clock::now();
		if (!pingsDone_ && rep_.mine.pingsSent < static_cast<uint32_t>(opt_.pings) && now >= nextPing) {
			send(MsgType::Ping, rep_.peerAddr, rep_.mine.pingsSent++, nowUs());
			lastPing = now;
			nextPing = now + interval;
		}
		if (!pingsDone_ && rep_.mine.pingsSent >= static_cast<uint32_t>(opt_.pings)) {
			uint32_t maxRtt = rtts_.empty() ? 0 : *std::max_element(rtts_.begin(), rtts_.end());
			auto grace = std::max(std::chrono::milliseconds(1000),
			                      std::chrono::milliseconds(3 * maxRtt / 1000));
			if (rep_.mine.pongsReceived == rep_.mine.pingsSent || now >= lastPing + grace) {
				pingsDone_ = true;
				fillRttStats(rtts_, rep_.mine);
			}
		}
		if (pingsDone_ && rep_.gotTheirs) break;
		if (pingsDone_ && now >= nextResult) {
			sendResult(rep_.peerAddr);
			nextResult = now + std::chrono::milliseconds(300);
		}

		auto wake = std::min(pingsDone_ ? nextResult : nextPing, hardStop);
		if (!pingsDone_ && rep_.mine.pingsSent >= static_cast<uint32_t>(opt_.pings))
			wake = now + std::chrono::milliseconds(50);
		StunAddress from;
		int wait = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
			wake - Clock::now()).count());
		ssize_t n = sock_.recvFrom(buf, sizeof(buf), std::max(wait, 0), from);
		if (n > 0) handle(buf, n, from);
	}
	if (!pingsDone_) {
		pingsDone_ = true;
		fillRttStats(rtts_, rep_.mine);
	}

	// Linger briefly so the peer can still get its pongs and our results.
	auto quietUntil = Clock::now() + std::chrono::milliseconds(1500);
	const auto lingerEnd = Clock::now() + std::chrono::seconds(5);
	sendResult(rep_.peerAddr);
	while (Clock::now() < quietUntil && Clock::now() < lingerEnd) {
		StunAddress from;
		ssize_t n = sock_.recvFrom(buf, sizeof(buf), 200, from);
		if (n > 0 && handle(buf, n, from)) quietUntil = Clock::now() + std::chrono::milliseconds(1500);
	}
}

} // namespace

PeerReport runPeer(const PeerOptions& opt) {
	std::ostream& ui = *opt.ui;
	PeerReport rep;
	rep.me.family = opt.family;
	rep.me.token  = randomToken();

	if (opt.detect) {
		ui << "  Step 1/3 — detecting this network's NAT type..." << std::endl;
		DetectOptions d;
		d.family       = opt.family;
		d.extraServers = opt.extraServers;
		d.timing       = opt.timing;
		d.log          = opt.log;
		rep.detect     = checkNat(d);
		rep.detectRan  = true;
		rep.me.natType = rep.detect.type;
		ui << "  NAT type   : " << natTypeColor(rep.detect.type) << CLR_BOLD
			<< natTypeName(rep.detect.type) << CLR_RESET
			<< (rep.detect.filteringTested ? "" : " (filtering not fully tested)") << "\n";
		if (rep.detect.type == NatType::UdpBlocked)
			throw std::runtime_error("UDP is blocked on this network — a direct peer test cannot work");
	} else {
		ui << "  Step 1/3 — NAT type detection skipped (--no-detect)" << std::endl;
	}

	UdpSocket sock(opt.family);
	sock.bind(opt.localPort);
	rep.me.localAddr = localOutboundAddr(opt.family, sock.localPort());

	ui << "  Step 2/3 — finding this socket's public address..." << std::endl;
	StunAddress keepalive;
	discoverMapping(sock, opt, rep.me, keepalive);
	ui << "  Public     : " CLR_CYAN << rep.me.publicAddr.str() << CLR_RESET
		<< (rep.me.symmetricMapping ? CLR_YELLOW "  (changes per destination — symmetric)" CLR_RESET : "")
		<< "\n  Local      : " << rep.me.localAddr.str() << "\n";

	rep.myCode = encodePeerCode(rep.me);
	ui << "\n" CLR_BOLD "  Your code  : " CLR_RESET CLR_GREEN CLR_BOLD << rep.myCode << CLR_RESET "\n"
		<< "  Send it to the other side and get theirs. Both must run at the same time.\n\n"
		<< "  Step 3/3 — connecting\n" << std::flush;

	Session s(opt, sock, rep);
	s.waitForPeer(keepalive);
	s.punch();
	if (rep.inbound && rep.outbound) s.measure();
	return rep;
}

// ── Reporting ───────────────────────────────────────────────────────────────

namespace {

const char* yesNo(bool b) { return b ? CLR_GREEN "works" CLR_RESET : CLR_RED "blocked" CLR_RESET; }

} // namespace

void printPeerReport(const PeerReport& r) {
	std::cout << "\n" CLR_BOLD "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
		"  Peer-to-Peer Result\n" CLR_RESET
		"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";
	std::cout << "  You        : " << r.me.publicAddr.str() << "  " << natTypeName(r.me.natType) << "\n";
	if (r.havePeer)
		std::cout << "  Peer       : " << r.peer.publicAddr.str() << "  " << natTypeName(r.peer.natType) << "\n";
	std::cout << "  Prediction : " << p2pVerdictName(r.prediction.verdict) << "\n\n";

	std::cout << "  You  → Peer: " << yesNo(r.outbound) << "\n";
	std::cout << "  Peer → You : " << yesNo(r.inbound) << "\n";

	const bool both = r.inbound && r.outbound;
	if (both) {
		std::cout << "  Path       : " << r.peerAddr.str() << " (" << r.path << ")";
		if (r.connectMs >= 0) std::cout << ", connected in " << r.connectMs << " ms";
		std::cout << "\n\n";

		const PeerStats& m = r.mine;
		std::cout << CLR_BOLD "  Round trip (your pings)\n" CLR_RESET;
		std::cout << "    Replies  : " << m.pongsReceived << "/" << m.pingsSent
			<< " (" << lossPct(m.pingsSent, m.pongsReceived) << "% loss)\n";
		if (m.pongsReceived)
			std::cout << "    RTT      : min " << ms(m.rttMinUs) << " / avg " << ms(m.rttAvgUs)
				<< " / max " << ms(m.rttMaxUs) << "\n"
				<< "    Jitter   : " << ms(m.jitterUs) << "\n";
		if (r.gotTheirs) {
			const PeerStats& t = r.theirs;
			std::cout << CLR_BOLD "  One-way loss\n" CLR_RESET;
			std::cout << "    You → Peer: " << lossPct(m.pingsSent, t.pingsReceived) << "% ("
				<< t.pingsReceived << "/" << m.pingsSent << " pings arrived)\n";
			std::cout << "    Peer → You: " << lossPct(t.pingsSent, m.pingsReceived) << "% ("
				<< m.pingsReceived << "/" << t.pingsSent << " pings arrived)\n";
			if (t.pongsReceived)
				std::cout << "  Peer's RTT : avg " << ms(t.rttAvgUs) << ", jitter " << ms(t.jitterUs) << "\n";
		} else {
			std::cout << CLR_YELLOW "  (the peer's measurements did not arrive)\n" CLR_RESET;
		}
	}

	std::cout << "\n  " CLR_BOLD "Verdict:" CLR_RESET " ";
	if (both)
		std::cout << CLR_GREEN "Direct P2P works between these two networks." CLR_RESET "\n";
	else if (r.inbound)
		std::cout << CLR_YELLOW "One-way only: the peer reaches you, but it never confirmed\n"
			"  receiving your packets." CLR_RESET "\n";
	else if (r.outbound)
		std::cout << CLR_YELLOW "One-way only: your packets reach the peer, but none of its\n"
			"  packets got through to you." CLR_RESET "\n";
	else if (r.havePeer && r.peer.publicAddr.ip == r.me.publicAddr.ip)
		std::cout << CLR_YELLOW "No path, but both sides are behind the same NAT (same public\n"
			"  IP) and this router does not loop packets back to itself (no hairpin\n"
			"  NAT). That says nothing about two different networks: run the test\n"
			"  from another network, or drop --no-lan to use the LAN path." CLR_RESET "\n";
	else
		std::cout << CLR_RED "No direct path found. A relay (TURN) or port forwarding\n"
			"  would be needed. Make sure both sides ran at the same time." CLR_RESET "\n";
	std::cout << "\n";
}

void writePeerJson(JsonWriter& j, const PeerReport& r) {
	auto info = [&](const PeerInfo& p) {
		j.beginObject();
		j.key("natType").value(natTypeId(p.natType));
		j.key("symmetricMapping").value(p.symmetricMapping);
		j.key("publicAddress").value(p.publicAddr);
		j.key("localAddress").value(p.localAddr);
		j.key("portDelta").value(static_cast<int>(p.portDelta));
		j.endObject();
	};
	auto stats = [&](const PeerStats& s) {
		j.beginObject();
		j.key("pingsSent").value(static_cast<int64_t>(s.pingsSent));
		j.key("pongsReceived").value(static_cast<int64_t>(s.pongsReceived));
		j.key("pingsReceived").value(static_cast<int64_t>(s.pingsReceived));
		if (s.pongsReceived) {
			j.key("rttMinMs").value(s.rttMinUs / 1000.0, 2);
			j.key("rttAvgMs").value(s.rttAvgUs / 1000.0, 2);
			j.key("rttMaxMs").value(s.rttMaxUs / 1000.0, 2);
			j.key("jitterMs").value(s.jitterUs / 1000.0, 2);
		}
		j.endObject();
	};

	j.key("mode").value("peer");
	j.key("ipVersion").value(r.me.family == AF_INET6 ? 6 : 4);
	if (r.detectRan) {
		j.key("detection").beginObject();
		writeResultJson(j, r.detect);
		j.endObject();
	}
	j.key("me"); info(r.me);
	j.key("myCode").value(r.myCode);
	if (r.havePeer) { j.key("peer"); info(r.peer); } else { j.key("peer").null(); }
	j.key("prediction").beginObject()
		.key("verdict").value(p2pVerdictId(r.prediction.verdict))
		.key("reason").value(r.prediction.reason)
		.endObject();
	j.key("targets").value(r.targets);
	j.key("outbound").value(r.outbound);
	j.key("inbound").value(r.inbound);
	j.key("connected").value(r.inbound && r.outbound);
	j.key("path").value(r.path);
	j.key("peerAddress").value(r.peerAddr);
	if (r.connectMs >= 0) j.key("connectMs").value(r.connectMs); else j.key("connectMs").null();
	if (r.inbound && r.outbound) {
		j.key("mine"); stats(r.mine);
		if (r.gotTheirs) {
			j.key("theirs"); stats(r.theirs);
			j.key("lossToPeerPct").value(lossPct(r.mine.pingsSent, r.theirs.pingsReceived));
			j.key("lossFromPeerPct").value(lossPct(r.theirs.pingsSent, r.mine.pingsReceived));
		}
	}
}
