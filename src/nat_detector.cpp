#include "nat_detector.hpp"

#include "colors.hpp"
#include "udp_socket.hpp"

#include <algorithm>
#include <chrono>
#include <ostream>
#include <set>
#include <stdexcept>
#include <utility>

// NAT type metadata

namespace {
struct NatTypeInfo {
	NatType     type;
	const char* id;
	const char* name;
};
const NatTypeInfo kTypes[] = {
	{NatType::Unknown,              "unknown",                "Unknown"},
	{NatType::UdpBlocked,           "udp-blocked",            "UDP Blocked"},
	{NatType::OpenInternet,         "open-internet",          "Open Internet"},
	{NatType::SymmetricUdpFirewall, "symmetric-udp-firewall", "Symmetric UDP Firewall"},
	{NatType::FullCone,             "full-cone",              "Full Cone NAT"},
	{NatType::RestrictedCone,       "restricted",             "Restricted NAT"},
	{NatType::PortRestrictedCone,   "port-restricted",        "Port Restricted NAT"},
	{NatType::Symmetric,            "symmetric",              "Symmetric NAT"},
};
const NatTypeInfo& info(NatType t) {
	for (const auto& i : kTypes)
		if (i.type == t) return i;
	return kTypes[0];
}
} // namespace

const char* natTypeName(NatType t) { return info(t).name; }
const char* natTypeId(NatType t)   { return info(t).id; }

bool natTypeFromId(const std::string& id, NatType& out) {
	for (const auto& i : kTypes)
		if (id == i.id) { out = i.type; return true; }
	return false;
}

const char* natTypeColor(NatType t) {
	switch (t) {
		case NatType::OpenInternet:
		case NatType::FullCone:             return CLR_GREEN;
		case NatType::SymmetricUdpFirewall:
		case NatType::RestrictedCone:
		case NatType::PortRestrictedCone:   return CLR_YELLOW;
		case NatType::Symmetric:
		case NatType::UdpBlocked:           return CLR_RED;
		default:                            return CLR_BLUE;
	}
}

const char* natTypeDescription(NatType t) {
	switch (t) {
		case NatType::UdpBlocked:
			return "All UDP traffic is blocked. P2P connections impossible.";
		case NatType::OpenInternet:
			return "No NAT and no inbound filtering. Ideal for P2P and gaming.";
		case NatType::SymmetricUdpFirewall:
			return "Public IP, but a firewall only lets in replies from the\n"
				"               address and port you sent to. P2P works with hole-punching.";
		case NatType::FullCone:
			return "Once a port is mapped, any external host can reach it.\n"
				"               Best NAT type. P2P works easily.";
		case NatType::RestrictedCone:
			return "External hosts can only send if you've contacted them first.\n"
				"               Good for most P2P (with hole-punching).";
		case NatType::PortRestrictedCone:
			return "Like Restricted NAT but also restricts by port.\n"
				"               P2P possible with hole-punching in most cases.";
		case NatType::Symmetric:
			return "Each destination gets a different mapped IP/port.\n"
				"               P2P with another Symmetric NAT is very difficult.";
		default:
			return "NAT type could not be determined.";
	}
}

const char* testOutcomeId(TestOutcome o) {
	switch (o) {
		case TestOutcome::Passed:   return "passed";
		case TestOutcome::Failed:   return "failed";
		case TestOutcome::Untested: return "untested";
		default:                    return "not-run";
	}
}

// Server pools

const StunServerList& defaultServers(int family) {
	static const StunServerList v4 = {
		{
			{ "stun.l.google.com",       19302 }, // RFC 5389 only
			{ "stun.cloudflare.com",     3478  }, // RFC 5389 only
			{ "stun.antisip.com",        3478  },
			{ "stun.schlund.de",         3478  },
			{ "stun.voipbuster.com",     3478  },
			{ "stun.ekiga.net",          3478  },
		},
		{
			{ "stun.schlund.de",          3478 },
			{ "stun.voipbuster.com",      3478 },
			{ "stun.sipgate.net",         3478 },
			{ "stun.ekiga.net",           3478 },
			{ "stun.antisip.com",         3478 },
			{ "stun.voip.blackberry.com", 3478 },
		},
	};
	// Servers with AAAA records. Few public servers offer a second IPv6
	// address, so filtering tests over IPv6 are often untested.
	static const StunServerList v6 = {
		{
			{ "stun.l.google.com",   19302 },
			{ "stun.cloudflare.com", 3478  },
			{ "stun.nextcloud.com",  3478  },
			{ "stun.antisip.com",    3478  },
		},
		{
			{ "stun.antisip.com",    3478  },
		},
	};
	return family == AF_INET6 ? v6 : v4;
}

namespace {

using Clock = std::chrono::steady_clock;

void heading(std::ostream* log, const char* title, const char* what) {
	if (log) *log << "\n" CLR_BOLD << title << CLR_RESET " — " << what << "\n";
}

// Phase 1: every distinct server (by resolved IP:port) is probed once, all at
// the same time. The response also tells us whether the server has a second
// address for the CHANGE-REQUEST tests.
void probeAll(UdpSocket& sock, const DetectOptions& opt, NatCheckResult& res,
		std::set<std::string>& contacted) {
	const StunServerList& pools = defaultServers(opt.family);

	std::vector<StunServer> cands = opt.extraServers;
	auto add = [&](const StunServer& s) {
		for (const auto& c : cands)
			if (c.host == s.host && c.port == s.port) return;
		cands.push_back(s);
	};
	for (const auto& s : pools.mapping) add(s);
	for (const auto& s : pools.change)  add(s);

	std::vector<std::string> hosts;
	for (const auto& c : cands) hosts.push_back(c.host);
	std::vector<std::string> ips = resolveHosts(hosts, opt.family);

	std::vector<StunTransaction> txs;
	for (size_t i = 0; i < cands.size(); ++i) {
		if (ips[i].empty()) {
			if (opt.log)
				*opt.log << CLR_YELLOW "  ✗ " << cands[i].host << " — DNS lookup failed\n" CLR_RESET;
			continue;
		}
		StunAddress dst(ips[i], cands[i].port);
		if (!contacted.insert(dst.str()).second) {
			if (opt.log)
				*opt.log << CLR_BLUE "  ↷ " << cands[i].host << " → " << dst.str()
					<< " (same address as an earlier server, skipped)\n" CLR_RESET;
			continue;
		}
		ServerProbe p;
		p.server     = cands[i];
		p.resolvedIp = ips[i];
		res.probes.push_back(p);

		StunTransaction t;
		t.label  = cands[i].host;
		t.server = dst;
		txs.push_back(t);
	}

	if (txs.empty())
		throw std::runtime_error("could not resolve any STUN server — is DNS working?");

	runTransactions(sock, txs, opt.timing, opt.log);

	for (size_t i = 0; i < txs.size(); ++i) {
		ServerProbe& p = res.probes[i];
		const StunTransaction& t = txs[i];
		p.reachable = t.answered && t.resp.mappedAddress.valid;
		if (!p.reachable) continue;
		p.mappedAddr = t.resp.mappedAddress;
		p.latencyMs  = t.rttMs;
		p.software   = t.resp.software;
		if (t.resp.otherAddress.valid) {
			p.altAddr = t.resp.otherAddress;
			p.rfc5780 = true;
		} else if (t.resp.changedAddress.valid) {
			p.altAddr = t.resp.changedAddress;
		}
	}
}

struct ChangeServer {
	const ServerProbe* probe;
	StunAddress        primary;
};

// Per-server state of one filtering test.
enum class Reply { Honoured, Ignored, Timeout };

struct FilterTest {
	uint32_t                         flags;
	const char*                      name;
	std::vector<ChangeServer>        servers;
	std::vector<Reply>               replies;
};

// Where a reply to `flags` should come from if the server honours it.
StunAddress expectedSource(const ChangeServer& s, uint32_t flags) {
	if (flags & CHANGE_IP) return s.probe->altAddr;               // alt IP, alt port
	return StunAddress(s.primary.ip, s.probe->altAddr.port);       // same IP, alt port
}

// Pick servers for a test. A server is unusable when we already sent a packet
// to the address its reply would come from: our own NAT would then let that
// reply in no matter how it filters, and the test would pass falsely.
std::vector<ChangeServer> pickServers(const NatCheckResult& res, uint32_t flags,
		const std::set<std::string>& contacted, std::ostream* log) {
	static constexpr size_t kMax = 3;
	std::set<std::string> contactedIps;
	for (const auto& p : res.probes) contactedIps.insert(p.resolvedIp);

	std::vector<ChangeServer> out;
	for (const auto& p : res.probes) {
		if (out.size() >= kMax) break;
		if (!p.reachable || !p.altAddr.valid) continue;
		ChangeServer cs{&p, StunAddress(p.resolvedIp, p.server.port)};
		StunAddress src = expectedSource(cs, flags);
		if (src.ip == cs.primary.ip && (flags & CHANGE_IP)) continue; // bogus alt
		if (src.port == cs.primary.port && !(flags & CHANGE_IP)) continue;
		bool tainted = (flags & CHANGE_IP) ? contactedIps.count(src.ip) > 0
		                                    : contacted.count(src.str()) > 0;
		if (tainted) {
			if (log)
				*log << CLR_YELLOW "  ↷ " << p.server.host << " — its alternate address "
					<< src.str() << " was already contacted; not used for this test\n" CLR_RESET;
			continue;
		}
		out.push_back(cs);
	}
	return out;
}

// Run Tests II and III together. Neither sends to a new address, so running
// them at once cannot open a pinhole that affects the other.
void runFilterTests(UdpSocket& sock, std::vector<FilterTest>& tests,
		const DetectOptions& opt) {
	std::vector<StunTransaction> txs;
	for (const auto& t : tests)
		for (const auto& s : t.servers) {
			StunTransaction tx;
			tx.label       = std::string(t.name) + " " + s.probe->server.host;
			tx.server      = s.primary;
			tx.changeFlags = t.flags;
			txs.push_back(tx);
		}
	runTransactions(sock, txs, opt.timing, opt.log);

	size_t k = 0;
	for (auto& t : tests) {
		t.replies.clear();
		for (const auto& s : t.servers) {
			const StunTransaction& tx = txs[k++];
			Reply r = Reply::Timeout;
			if (tx.answered) {
				const StunAddress& from = tx.resp.senderAddr;
				bool honoured = (t.flags & CHANGE_IP)
					? from.ip != s.primary.ip
					: (from.ip == s.primary.ip && from.port != s.primary.port);
				r = honoured ? Reply::Honoured : Reply::Ignored;
				if (!honoured && opt.log)
					*opt.log << CLR_YELLOW "  ⚠ " << s.probe->server.host
						<< " replied from its primary address — it ignores CHANGE-REQUEST\n" CLR_RESET;
			}
			t.replies.push_back(r);
		}
	}
}

// Turn the per-server replies into an outcome. A timeout only counts as
// "filtered" if that server's changed address is proven alive, by sending it
// a plain request afterwards (safe now: all filtering tests are done).
std::vector<TestOutcome> conclude(UdpSocket& sock, const std::vector<FilterTest>& tests,
		const DetectOptions& opt) {
	std::vector<TestOutcome> out(tests.size(), TestOutcome::Untested);
	std::vector<StunTransaction> verify;
	std::vector<size_t> owner;
	for (size_t i = 0; i < tests.size(); ++i) {
		const FilterTest& t = tests[i];
		if (std::find(t.replies.begin(), t.replies.end(), Reply::Honoured) != t.replies.end()) {
			out[i] = TestOutcome::Passed;
			continue;
		}
		for (size_t j = 0; j < t.servers.size(); ++j) {
			if (t.replies[j] != Reply::Timeout) continue;
			StunTransaction tx;
			tx.label  = std::string("verify ") + t.servers[j].probe->server.host;
			tx.server = expectedSource(t.servers[j], t.flags);
			verify.push_back(tx);
			owner.push_back(i);
		}
	}
	if (verify.empty()) return out;

	heading(opt.log, "Verify", "check that the changed addresses of timed-out servers are alive");
	runTransactions(sock, verify, opt.timing, opt.log);
	for (size_t k = 0; k < verify.size(); ++k)
		if (verify[k].answered) out[owner[k]] = TestOutcome::Failed;
	return out;
}

} // namespace

// NAT Type Detection
//
//   Phase 1 — Probe every built-in server once, in parallel, each at a single
//             resolved address (deduplicated, so one destination is never
//             counted twice).
//   No NAT  — Mapped IP equals the local IP: Test II separates Open Internet
//             from a Symmetric UDP Firewall (RFC 3489 §10.1).
//   Phase 2 — Mapped IP:port differs between destinations → Symmetric NAT.
//   Phase 3 — Filtering via CHANGE-REQUEST: Test II (change IP + port) and
//             Test III (change port), run together.
NatCheckResult checkNat(const DetectOptions& opt) {
	NatCheckResult res;
	res.family = opt.family;
	const auto t0 = Clock::now();
	auto finish = [&]() -> NatCheckResult& {
		res.timeMs = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
			Clock::now() - t0).count());
		return res;
	};

	UdpSocket sock(opt.family);
	sock.bind(0);

	// Without a route there is nothing to measure; "UDP Blocked" would mislead.
	res.localAddr = localOutboundAddr(opt.family, sock.localPort());
	if (!res.localAddr.valid)
		throw std::runtime_error(std::string("no ") +
			(opt.family == AF_INET6 ? "IPv6" : "IPv4") +
			" route to the internet on this machine");

	std::set<std::string> contacted; // every IP:port a packet was sent to
	heading(opt.log, "Phase 1", "probing all STUN servers in parallel");
	probeAll(sock, opt, res, contacted);

	const ServerProbe* first = nullptr;
	for (const auto& p : res.probes)
		if (p.reachable) { first = &p; break; }
	if (!first) {
		res.type = NatType::UdpBlocked;
		res.filteringTested = true;
		return finish();
	}
	res.publicAddr = first->mappedAddr;

	const bool noNat = res.localAddr.ip == res.publicAddr.ip;

	if (!noNat) {
		heading(opt.log, "Phase 2", "comparing the mapped address seen by each server");
		bool same = true;
		for (const auto& p : res.probes) {
			if (!p.reachable) continue;
			++res.distinctMappings;
			if (opt.log)
				*opt.log << "  " << p.server.host << " (" << p.resolvedIp << ") → "
					<< p.mappedAddr.str() << (p.mappedAddr == res.publicAddr ? "" : CLR_RED "  ≠" CLR_RESET)
					<< "\n";
			if (p.mappedAddr != res.publicAddr) same = false;
		}
		if (res.distinctMappings < 2 && opt.log)
			*opt.log << CLR_YELLOW "  ⚠ Only one server answered — Symmetric NAT cannot be ruled out\n" CLR_RESET;
		if (!same) {
			res.type = NatType::Symmetric;
			res.filteringTested = true; // filtering does not change the verdict
			return finish();
		}
	} else if (opt.log) {
		*opt.log << "\n" CLR_BOLD "No NAT" CLR_RESET " — public IP " << res.publicAddr.ip
			<< " is a local address; testing inbound filtering\n";
	}

	heading(opt.log, "Phase 3", "filtering tests via CHANGE-REQUEST (RFC 3489 / RFC 5780)");
	std::vector<FilterTest> tests;
	tests.push_back({CHANGE_IP | CHANGE_PORT, "Test II", {}, {}});
	if (!noNat) tests.push_back({CHANGE_PORT, "Test III", {}, {}});
	for (auto& t : tests) t.servers = pickServers(res, t.flags, contacted, opt.log);
	if (opt.log)
		for (const auto& t : tests) {
			*opt.log << "  " << t.name << " servers:";
			if (t.servers.empty()) *opt.log << CLR_YELLOW " none usable" CLR_RESET;
			for (const auto& s : t.servers)
				*opt.log << " " << s.probe->server.host
					<< (s.probe->rfc5780 ? " (RFC 5780)" : " (RFC 3489)");
			*opt.log << "\n";
		}

	runFilterTests(sock, tests, opt);
	std::vector<TestOutcome> oc = conclude(sock, tests, opt);
	res.test2 = oc[0];

	if (noNat) {
		res.type = res.test2 == TestOutcome::Passed ? NatType::OpenInternet
		                                            : NatType::SymmetricUdpFirewall;
		res.filteringTested = res.test2 != TestOutcome::Untested;
		return finish();
	}

	res.test3 = oc[1];
	if (res.test2 == TestOutcome::Passed) {
		res.type = NatType::FullCone;
		res.filteringTested = true;
		res.test3 = TestOutcome::NotRun; // answered, but irrelevant
	} else if (res.test3 == TestOutcome::Passed) {
		res.type = NatType::RestrictedCone;
		res.filteringTested = res.test2 == TestOutcome::Failed; // else maybe Full Cone
	} else {
		res.type = NatType::PortRestrictedCone;
		res.filteringTested = res.test3 == TestOutcome::Failed;
	}
	return finish();
}
