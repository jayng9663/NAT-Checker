// NAT Type Checker for Linux — CLI entry point.
//
//   nat_check [OPTIONS]        detect this network's NAT type (STUN, RFC 3489/5389/5780)
//   nat_check peer [OPTIONS]   test a direct UDP path to another network
//   nat_check group [OPTIONS]  test every pair in a group of up to 8 networks
//   nat_check serve [OPTIONS]  introduction server for group tests
//
// See README.md for protocol details.

#include "colors.hpp"
#include "group.hpp"
#include "json.hpp"
#include "nat_detector.hpp"
#include "output.hpp"
#include "peer.hpp"
#include "serve.hpp"
#include "term.hpp"

#include <algorithm>
#include <unistd.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#ifndef NATCHECK_VERSION
#define NATCHECK_VERSION "dev"
#endif

namespace {

constexpr int kExitError = 1;
constexpr int kExitUsage = 2;
constexpr int kExitNoP2P = 3; // peer / group mode: no two-way path (for every pair)

struct UsageError : std::runtime_error {
	using std::runtime_error::runtime_error;
};

int parseInt(const std::string& opt, const std::string& v, int lo, int hi) {
	size_t used = 0;
	long n = 0;
	try {
		n = std::stol(v, &used);
	} catch (...) {
		used = 0;
	}
	if (used != v.size() || v.empty() || n < lo || n > hi)
		throw UsageError(opt + ": expected a number from " + std::to_string(lo) +
				" to " + std::to_string(hi) + ", got '" + v + "'");
	return static_cast<int>(n);
}

enum class Mode { Detect, Peer, Group, Serve };

const char* modeName(Mode m) {
	switch (m) {
		case Mode::Peer:  return "peer";
		case Mode::Group: return "group";
		case Mode::Serve: return "serve";
		default:          return "detect";
	}
}

struct Args {
	Mode                     mode        = Mode::Detect;
	DetectOptions            detect;
	PeerOptions              peer;
	GroupOptions             group;
	ServeOptions             serve;
	bool                     localPortSet = false;
	std::vector<std::string> serverSpecs;
	// Options seen, with the modes they apply to (checked after parsing).
	std::vector<std::pair<std::string, std::vector<Mode>>> scoped;
	uint16_t                 defaultPort = 3478;
	bool                     verbose     = false;
	bool                     json        = false;
	bool                     hideIp      = false;
	bool                     noChat      = false;
	ColorMode                color       = ColorMode::Auto;
	bool                     help        = false;
	bool                     version     = false;
};

Args parseArgs(int argc, char** argv) {
	Args a;
	int i = 1;
	if (i < argc) {
		std::string sub = argv[i];
		if (sub == "peer")        { a.mode = Mode::Peer;  ++i; }
		else if (sub == "group")  { a.mode = Mode::Group; ++i; }
		else if (sub == "serve")  { a.mode = Mode::Serve; ++i; }
		else if (sub == "detect") { ++i; }
	}

	for (; i < argc; ++i) {
		std::string arg = argv[i];
		std::string val;
		bool hasInline = false;
		if (arg.rfind("--", 0) == 0) {
			auto eq = arg.find('=');
			if (eq != std::string::npos) {
				val = arg.substr(eq + 1);
				arg = arg.substr(0, eq);
				hasInline = true;
			}
		}
		auto need = [&]() -> std::string {
			if (hasInline) return val;
			if (i + 1 >= argc) throw UsageError(arg + " needs a value");
			return argv[++i];
		};
		const std::vector<Mode> P = {Mode::Peer}, PG = {Mode::Peer, Mode::Group},
			G = {Mode::Group}, PGS = {Mode::Peer, Mode::Group, Mode::Serve};
		auto only = [&](const std::vector<Mode>& modes) { a.scoped.push_back({arg, modes}); };

		if (arg == "-h" || arg == "--help")            a.help = true;
		else if (arg == "--version")                   a.version = true;
		else if (arg == "-v" || arg == "--verbose")    a.verbose = true;
		else if (arg == "--json")                      a.json = true;
		else if (arg == "--no-color")                  a.color = ColorMode::Never;
		else if (arg == "--hide-ip")                   a.hideIp = true;
		else if (arg == "-4" || arg == "--ipv4")       a.detect.family = AF_INET;
		else if (arg == "-6" || arg == "--ipv6")       a.detect.family = AF_INET6;
		else if (arg == "-s" || arg == "--server")     a.serverSpecs.push_back(need());
		else if (arg == "-p" || arg == "--port")
			a.defaultPort = static_cast<uint16_t>(parseInt(arg, need(), 1, 65535));
		else if (arg == "-t" || arg == "--timeout")
			a.detect.timing.timeoutMs = parseInt(arg, need(), 100, 30000);
		// peer / group / serve
		else if (arg == "-c" || arg == "--code")       { only(P); a.peer.peerCode = need(); }
		else if (arg == "-l" || arg == "--local-port") {
			only(PGS);
			a.peer.localPort = static_cast<uint16_t>(parseInt(arg, need(), 1, 65535));
			a.localPortSet = true;
		}
		else if (arg == "--no-detect")                 { only(PG); a.peer.detect = false; }
		else if (arg == "--no-lan")                    { only(PG); a.peer.allowLan = false; }
		else if (arg == "--pings")                     { only(PG); a.peer.pings = parseInt(arg, need(), 1, 10000); }
		else if (arg == "--interval")                  { only(PG); a.peer.intervalMs = parseInt(arg, need(), 10, 10000); }
		else if (arg == "--punch-time")                { only(PG); a.peer.punchSecs = parseInt(arg, need(), 5, 3600); }
		else if (arg == "--spray")                     { only(PG); a.peer.spray = parseInt(arg, need(), 0, 250); }
		else if (arg == "-j" || arg == "--join")       { only(G); a.group.join = need(); }
		else if (arg == "-S" || arg == "--server-addr"){ only(G); a.group.serverAddr = need(); }
		else if (arg == "-n" || arg == "--name")       { only(G); a.group.name = need(); }
		else if (arg == "--no-chat")                   { only(G); a.noChat = true; }
		else
			throw UsageError("unknown option: " + arg);
	}

	for (const auto& sc : a.scoped) {
		if (std::find(sc.second.begin(), sc.second.end(), a.mode) != sc.second.end()) continue;
		std::string where;
		for (size_t k = 0; k < sc.second.size(); ++k)
			where += (k ? (k + 1 == sc.second.size() ? " or " : ", ") : "") +
				std::string("'nat_check ") + modeName(sc.second[k]) + "'";
		throw UsageError(sc.first + " only applies to " + where);
	}
	if (a.mode == Mode::Serve && !a.serverSpecs.empty())
		throw UsageError("--server does not apply to 'nat_check serve' (use --local-port for its port)");

	for (const auto& spec : a.serverSpecs) {
		StunServer s{"", a.defaultPort};
		if (!splitHostPort(spec, s.host, s.port) || s.host.empty())
			throw UsageError("--server: cannot parse '" + spec + "' (use host or host:port)");
		a.detect.extraServers.push_back(s);
	}
	a.peer.family       = a.detect.family;
	a.peer.extraServers = a.detect.extraServers;
	a.peer.timing       = a.detect.timing;
	a.serve.family      = a.detect.family;
	if (a.localPortSet) a.serve.port = a.peer.localPort;
	return a;
}

void printSettings(const Args& a) {
	const StunServerList& pools = defaultServers(a.detect.family);
	std::cout << CLR_BOLD "  STUN servers : " CLR_RESET
		<< pools.mapping.size() << " for mapping, " << pools.change.size()
		<< " for filtering tests (see --help)\n";
	for (const auto& s : a.detect.extraServers)
		std::cout << CLR_BOLD "  Custom       : " CLR_RESET << s.host << ":" << s.port << "\n";
	std::cout << CLR_BOLD "  IP version   : " CLR_RESET
		<< (a.detect.family == AF_INET6 ? "IPv6" : "IPv4") << "\n";
	std::cout << CLR_BOLD "  Timeout      : " CLR_RESET << a.detect.timing.timeoutMs << " ms\n\n";
}

int runDetect(Args& args) {
	if (args.json) {
		if (args.verbose) args.detect.log = &std::cerr;
		JsonWriter j(std::cout);
		j.beginObject();
		j.key("tool").value("nat_check");
		j.key("version").value(NATCHECK_VERSION);
		int rc = 0;
		try {
			writeResultJson(j, checkNat(args.detect));
		} catch (const std::exception& ex) {
			j.key("error").value(ex.what());
			rc = kExitError;
		}
		j.endObject();
		return rc;
	}

	if (args.verbose) args.detect.log = &std::cout;
	printBanner();
	printSettings(args);
	std::cout << "  Running detection..." << std::endl;
	try {
		printResult(checkNat(args.detect));
	} catch (const std::exception& ex) {
		std::cerr << CLR_RED "\nError: " << ex.what() << CLR_RESET "\n";
		return kExitError;
	}
	return 0;
}

int runPeerMode(Args& args) {
	// In JSON mode stdout is reserved for the JSON document; everything a
	// person needs to see (the code, the prompt, progress) goes to stderr.
	PeerOptions& opt = args.peer;
	opt.ui = args.json ? &std::cerr : &std::cout;
	if (args.verbose) opt.log = opt.ui;

	if (!args.json) printBanner();
	*opt.ui << CLR_BOLD "  Peer-to-peer test" CLR_RESET
		" — run this on both networks at the same time\n\n";

	PeerReport rep;
	std::string error;
	try {
		rep = runPeer(opt);
	} catch (const std::exception& ex) {
		error = ex.what();
	}

	if (args.json) {
		JsonWriter j(std::cout);
		j.beginObject();
		j.key("tool").value("nat_check");
		j.key("version").value(NATCHECK_VERSION);
		if (error.empty()) writePeerJson(j, rep);
		else j.key("error").value(error);
		j.endObject();
	} else if (!error.empty()) {
		std::cerr << CLR_RED "\nError: " << error << CLR_RESET "\n";
	} else {
		printPeerReport(rep);
	}
	if (!error.empty()) return kExitError;
	return rep.inbound && rep.outbound ? 0 : kExitNoP2P;
}

int runGroupMode(Args& args) {
	GroupOptions& opt = args.group;
	opt.peer = args.peer;
	opt.peer.ui = args.json ? &std::cerr : &std::cout;
	if (args.verbose) opt.peer.log = opt.peer.ui;

	if (!args.json) printBanner();
	*opt.peer.ui << CLR_BOLD "  Group test" CLR_RESET " — every pair among up to "
		<< kMaxGroup << " networks\n\n";

	// Chat after the results, when a person is typing (not with --json).
	opt.chat = !args.noChat && !args.json && isatty(STDIN_FILENO);
	bool printed = false;
	if (!args.json)
		opt.onResult = [&](const GroupReport& r) { printGroupReport(r); printed = true; };

	GroupReport rep;
	std::string error;
	try {
		rep = runGroup(opt);
	} catch (const std::exception& ex) {
		error = ex.what();
	}

	if (args.json) {
		JsonWriter j(std::cout);
		j.beginObject();
		j.key("tool").value("nat_check");
		j.key("version").value(NATCHECK_VERSION);
		if (error.empty()) writeGroupJson(j, rep);
		else j.key("error").value(error);
		j.endObject();
	} else if (!error.empty()) {
		std::cerr << CLR_RED "\nError: " << error << CLR_RESET "\n";
	}
	if (!error.empty() && !printed) return kExitError;
	return groupAllConnected(rep) ? 0 : kExitNoP2P;
}

int runServeMode(Args& args) {
	ServeOptions& opt = args.serve;
	opt.ui = &std::cout;
	if (args.verbose) opt.log = &std::cout;
	if (args.json) {
		std::cerr << "nat_check: --json does not apply to 'nat_check serve'\n";
		return kExitUsage;
	}
	printBanner();
	std::cout << CLR_BOLD "  Introduction server" CLR_RESET " for 'nat_check group'\n";
	try {
		runServer(opt);
	} catch (const std::exception& ex) {
		std::cerr << CLR_RED "\nError: " << ex.what() << CLR_RESET "\n";
		return kExitError;
	}
	return 0;
}

} // namespace

int main(int argc, char** argv) {
	Args args;
	try {
		args = parseArgs(argc, argv);
	} catch (const UsageError& e) {
		std::cerr << "nat_check: " << e.what() << "\nTry '" << argv[0] << " --help'.\n";
		return kExitUsage;
	}
	setupColor(args.color);
	if (args.hideIp) hideIps();

	if (args.help) {
		switch (args.mode) {
			case Mode::Peer:  printPeerUsage(argv[0]); break;
			case Mode::Group: printGroupUsage(argv[0]); break;
			case Mode::Serve: printServeUsage(argv[0]); break;
			default:          printUsage(argv[0]); break;
		}
		return 0;
	}
	if (args.version) { std::cout << "nat_check " NATCHECK_VERSION "\n"; return 0; }

	switch (args.mode) {
		case Mode::Peer:  return runPeerMode(args);
		case Mode::Group: return runGroupMode(args);
		case Mode::Serve: return runServeMode(args);
		default:          return runDetect(args);
	}
}
