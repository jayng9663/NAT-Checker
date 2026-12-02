#include "output.hpp"

#include "colors.hpp"
#include "group_proto.hpp"
#include "json.hpp"

#include <iomanip>
#include <sys/socket.h>
#include <iostream>

#ifndef NATCHECK_VERSION
#define NATCHECK_VERSION "dev"
#endif

void printBanner() {
	std::cout << "\n";
	std::cout << CLR_BOLD CLR_CYAN;
	std::cout << "  ╔═══════════════════════════════════════╗\n";
	std::cout << "  ║            NAT Type Checker           ║\n";
	std::cout << "  ║   RFC 3489 / RFC 5389 / RFC 5780      ║\n";
	std::cout << "  ╚═══════════════════════════════════════╝\n";
	std::cout << CLR_RESET;
	std::cout << CLR_BLUE "  v" NATCHECK_VERSION CLR_RESET "\n\n";
}

static const char* outcomeText(TestOutcome o) {
	switch (o) {
		case TestOutcome::Passed:   return CLR_GREEN "passed" CLR_RESET;
		case TestOutcome::Failed:   return CLR_YELLOW "blocked" CLR_RESET;
		case TestOutcome::Untested: return CLR_BLUE "untested" CLR_RESET;
		default:                    return "not run";
	}
}

void printResult(const NatCheckResult& r) {
	std::cout << "\n";
	std::cout << CLR_BOLD "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n" CLR_RESET;
	std::cout << CLR_BOLD "  Server Probe Summary\n" CLR_RESET;
	std::cout << "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";

	for (const auto& p : r.probes) {
		std::string tag = p.server.host + ":" + std::to_string(p.server.port);
		if (p.reachable) {
			std::cout << "  " CLR_GREEN "✓" CLR_RESET " "
				<< std::left << std::setw(30) << tag
				<< " mapped=" CLR_CYAN << std::setw(22) << p.mappedAddr.str() << CLR_RESET
				<< " " CLR_BLUE << std::right << std::setw(4) << p.latencyMs << "ms" CLR_RESET;
			if (p.altAddr.valid)
				std::cout << "  " << (p.rfc5780 ? "RFC 5780" : "RFC 3489");
			std::cout << "\n";
		} else {
			std::cout << "  " CLR_RED "✗" CLR_RESET " "
				<< std::left << std::setw(30) << tag
				<< CLR_RED " no reply" CLR_RESET "\n";
		}
	}

	const char* col = natTypeColor(r.type);

	std::cout << "\n" CLR_BOLD "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n" CLR_RESET;
	std::cout << CLR_BOLD "  NAT Detection Result\n" CLR_RESET;
	std::cout << "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";

	std::cout << "  NAT Type   : " << col << CLR_BOLD << natTypeName(r.type) << CLR_RESET << "\n";
	std::cout << "  Description: " << natTypeDescription(r.type) << "\n\n";

	if (r.publicAddr.valid)
		std::cout << "  Public IP  : " CLR_CYAN << r.publicAddr.str() << CLR_RESET "\n";
	if (r.localAddr.valid)
		std::cout << "  Local IP   : " CLR_BLUE << r.localAddr.str() << CLR_RESET "\n";
	if (r.test2 != TestOutcome::NotRun || r.test3 != TestOutcome::NotRun) {
		std::cout << "  Filtering  : Test II " << outcomeText(r.test2);
		if (r.test3 != TestOutcome::NotRun) std::cout << ", Test III " << outcomeText(r.test3);
		std::cout << "\n";
	}
	std::cout << "  Time       : " CLR_BLUE << r.timeMs << " ms" CLR_RESET "\n";

	std::cout << "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";

	// P2P compatibility
	std::cout << CLR_BOLD "  P2P / Gaming Compatibility:\n" CLR_RESET;
	switch (r.type) {
		case NatType::OpenInternet:
		case NatType::FullCone:
			std::cout << "  " CLR_GREEN "● Excellent — Open/Full Cone allows easy P2P\n" CLR_RESET;
			break;
		case NatType::SymmetricUdpFirewall:
		case NatType::RestrictedCone:
		case NatType::PortRestrictedCone:
			std::cout << "  " CLR_YELLOW "◑ Moderate — Hole-punching typically works\n" CLR_RESET;
			break;
		case NatType::Symmetric:
			std::cout << "  " CLR_RED "○ Poor — Symmetric NAT; relay (TURN) often needed\n" CLR_RESET;
			break;
		case NatType::UdpBlocked:
			std::cout << "  " CLR_RED "✗ None — UDP blocked; no P2P possible\n" CLR_RESET;
			break;
		default:
			std::cout << "  " CLR_BLUE "? Unknown\n" CLR_RESET;
			break;
	}

	if (!r.filteringTested) {
		std::cout << "\n  " CLR_YELLOW "Note:" CLR_RESET;
		if (r.type == NatType::RestrictedCone)
			std::cout << " Test II could not be verified, so this could also be Full Cone NAT.\n";
		else
			std::cout << " Filtering was NOT fully tested: no STUN server with a working second\n"
				<< "  address (RFC 3489 CHANGED-ADDRESS / RFC 5780 OTHER-ADDRESS) was usable,\n"
				<< "  so this is the most cautious result, not a measured one.\n";
		std::cout << "  Try another server: " CLR_CYAN "nat_check --server <host>[:port]" CLR_RESET "\n";
	}
	std::cout << "\n";
}

void writeResultJson(JsonWriter& j, const NatCheckResult& r) {
	j.key("ipVersion").value(r.family == AF_INET6 ? 6 : 4);
	j.key("natType").value(natTypeId(r.type));
	j.key("natTypeName").value(natTypeName(r.type));
	j.key("filteringTested").value(r.filteringTested);
	j.key("tests").beginObject()
		.key("changeIpAndPort").value(testOutcomeId(r.test2))
		.key("changePort").value(testOutcomeId(r.test3))
		.endObject();
	j.key("publicAddress").value(r.publicAddr);
	j.key("localAddress").value(r.localAddr);
	j.key("timeMs").value(r.timeMs);
	j.key("servers").beginArray();
	for (const auto& p : r.probes) {
		j.beginObject();
		j.key("host").value(p.server.host);
		j.key("port").value(static_cast<int>(p.server.port));
		j.key("ip").value(p.resolvedIp);
		j.key("reachable").value(p.reachable);
		j.key("mappedAddress").value(p.mappedAddr);
		if (p.reachable) j.key("latencyMs").value(p.latencyMs);
		j.key("alternateAddress").value(p.altAddr);
		if (p.altAddr.valid) j.key("rfc").value(p.rfc5780 ? 5780 : 3489);
		if (!p.software.empty()) j.key("software").value(p.software);
		j.endObject();
	}
	j.endArray();
}

static void printPool(const std::vector<StunServer>& pool) {
	for (const auto& s : pool)
		std::cout << "    " << s.host << ":" << s.port << "\n";
}

void printUsage(const char* prog) {
	std::cout << "Usage: " << prog << " [OPTIONS]          detect this network's NAT type\n"
		<< "       " << prog << " peer [OPTIONS]     test a direct path to another network\n"
		<< "       " << prog << " group [OPTIONS]    test every pair in a group of networks\n"
		<< "       " << prog << " serve [OPTIONS]    introduction server for group tests\n"
		<< "                                    (each has its own --help)\n\n"
		<< "Options:\n"
		<< "  -s, --server <host[:port]>  Extra STUN server, tried first (repeatable)\n"
		<< "  -p, --port <port>           Port for --server entries without one (default 3478)\n"
		<< "  -4, --ipv4                  Use IPv4 (default)\n"
		<< "  -6, --ipv6                  Use IPv6\n"
		<< "  -t, --timeout <ms>          Per-request timeout, 100-30000 (default 2000)\n"
		<< "  -v, --verbose               Show every request and reply\n"
		<< "      --json                  Print the result as JSON on stdout (verbose\n"
		<< "                              output, if any, goes to stderr)\n"
		<< "      --no-color              Disable colors (also off when not a terminal\n"
		<< "                              or when NO_COLOR is set)\n"
		<< "      --hide-ip               Mask every IPv4/IPv6 address in the output\n"
		<< "                              (for demos and screenshots; works in every mode)\n"
		<< "  -h, --help                  Show this help\n"
		<< "      --version               Show version and exit\n\n"
		<< "Built-in servers (only those advertising a second address are used for\n"
		<< "the filtering tests):\n";
	for (int fam : {AF_INET, AF_INET6}) {
		const StunServerList& l = defaultServers(fam);
		std::cout << "  " << (fam == AF_INET ? "IPv4" : "IPv6") << " mapping:\n";
		printPool(l.mapping);
		std::cout << "  " << (fam == AF_INET ? "IPv4" : "IPv6") << " filtering tests:\n";
		printPool(l.change);
	}
	std::cout << "\nExamples:\n"
		<< "  " << prog << "\n"
		<< "  " << prog << " -v\n"
		<< "  " << prog << " -6\n"
		<< "  " << prog << " --json | jq -r .natType\n"
		<< "  " << prog << " --server stun.example.com:3478\n\n"
		<< "Exit status: 0 on success, 1 on error, 2 on bad usage.\n";
}

void printPeerUsage(const char* prog) {
	std::cout << "Usage: " << prog << " peer [OPTIONS]\n\n"
		<< "Test whether two networks can talk directly over UDP (hole punching),\n"
		<< "and measure RTT, jitter and loss in each direction. Run it on both sides\n"
		<< "at the same time and swap the printed codes (by chat, mail, ...):\n\n"
		<< "  A$ " << prog << " peer          B$ " << prog << " peer\n"
		<< "     Your code: NC1-...           Your code: NC1-...\n"
		<< "     > <paste B's code>           > <paste A's code>\n\n"
		<< "Nothing is relayed: STUN is only used to learn each side's public address.\n"
		<< "The code holds your public and LAN address, so share it only with the\n"
		<< "person you are testing with.\n\n"
		<< "Peer options:\n"
		<< "  -c, --code <code>      The peer's code (skips the prompt)\n"
		<< "  -l, --local-port <p>   Bind this local UDP port (default: random)\n"
		<< "      --no-detect        Skip NAT type detection (faster; less accurate prediction)\n"
		<< "      --pings <n>        Pings to send once connected (default 20)\n"
		<< "      --interval <ms>    Time between pings (default 100)\n"
		<< "      --punch-time <s>   Give up hole punching after this long (default 60)\n"
		<< "      --spray <n>        Extra ports to try either side of the predicted port\n"
		<< "                         of a Symmetric peer (default: 16 if needed, else 0)\n"
		<< "      --no-lan           Don't try the peer's LAN address when on the same NAT\n\n"
		<< "Common options: -4, -6, -s/--server, -t/--timeout, -v, --json, --no-color, --hide-ip\n"
		<< "(with --json, the code and prompts go to stderr and the report to stdout)\n\n"
		<< "Exit status: 0 two-way path works, 3 no two-way path, 1 error, 2 bad usage.\n";
}

void printGroupUsage(const char* prog) {
	std::cout << "Usage: " << prog << " group [OPTIONS]                  open a room\n"
		<< "       " << prog << " group --join <code> [OPTIONS]    join one\n\n"
		<< "A chat room for up to 8 networks that is also a live test of every direct\n"
		<< "path between them. The chat opens as soon as you are in; anyone can join or\n"
		<< "leave at any time. Each member hole-punches to every other and keeps a light\n"
		<< "ping (one a second) running on each link; type /status to see the RTT,\n"
		<< "jitter and loss of every pair (only you see it).\n\n"
		<< "With an introduction server ('" << prog << " serve' on any machine with a public\n"
		<< "IP), the code is a short room code and nobody pastes anything back:\n\n"
		<< "  A$ " << prog << " group -S server.example.com      Room code: K7Q-4M2\n"
		<< "  B$ " << prog << " group -S server.example.com --join K7Q-4M2\n\n"
		<< "Without one, the first member hosts and prints an NC1- group code. If the\n"
		<< "host's NAT is strict, it pastes a joiner's code so its NAT lets them in.\n\n"
		<< "Chat goes directly between members (plain text, not encrypted); to a member\n"
		<< "without a direct path it goes through the server or host. In the chat:\n"
		<< "/status, /who, /help, /quit (or Ctrl-C).\n\n"
		<< "Group options:\n"
		<< "  -j, --join <code>          Join a room: room code or NC1- group code\n"
		<< "  -S, --server-addr <h[:p]>  Introduction server (default port "
		<< kDefaultServePort << ")\n"
		<< "  -n, --name <name>          Name shown to the others (default: host name)\n"
		<< "      --duration <s>         Leave after this long (for scripts; with --json\n"
		<< "                             the last status is printed as JSON)\n\n"
		<< "Also: -l/--local-port, --no-detect, --punch-time, --spray, --no-lan (see\n"
		<< "'" << prog << " peer --help'), and -4, -6, -s, -t, -v, --json, --no-color, --hide-ip.\n\n"
		<< "Exit status: 0 every pair connects, 3 some pair does not, 1 error, 2 bad usage.\n";
}

void printServeUsage(const char* prog) {
	std::cout << "Usage: " << prog << " serve [OPTIONS]\n\n"
		<< "Run an introduction server for '" << prog << " group'. Run it on a machine\n"
		<< "with a public IP whose firewall lets UDP in on the port. It hands out room\n"
		<< "codes, tells members about each other and passes their results around;\n"
		<< "it never relays test traffic. Rooms close after 10 minutes idle.\n\n"
		<< "Options:\n"
		<< "  -l, --local-port <port>  UDP port to listen on (default " << kDefaultServePort << ")\n"
		<< "  -4, -6                   IPv4 (default) or IPv6\n"
		<< "  -v, --verbose            Log every datagram\n"
		<< "      --hide-ip            Mask member addresses in the log\n";
}
