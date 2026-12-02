// NAT Type Checker for Linux — CLI entry point.
//
//   nat_check [OPTIONS]        detect this network's NAT type (STUN, RFC 3489/5389/5780)
//   nat_check peer [OPTIONS]   test a direct UDP path to another network
//
// See README.md for protocol details.

#include "colors.hpp"
#include "json.hpp"
#include "nat_detector.hpp"
#include "output.hpp"
#include "peer.hpp"
#include "term.hpp"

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
constexpr int kExitNoP2P = 3; // peer mode: no two-way path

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

struct Args {
	bool                     peerMode    = false;
	DetectOptions            detect;
	PeerOptions              peer;
	std::vector<std::string> serverSpecs;
	std::vector<std::string> peerOnly;   // peer options seen (error outside peer mode)
	uint16_t                 defaultPort = 3478;
	bool                     verbose     = false;
	bool                     json        = false;
	ColorMode                color       = ColorMode::Auto;
	bool                     help        = false;
	bool                     version     = false;
};

Args parseArgs(int argc, char** argv) {
	Args a;
	int i = 1;
	if (i < argc && std::string(argv[i]) == "peer") { a.peerMode = true; ++i; }
	else if (i < argc && std::string(argv[i]) == "detect") { ++i; }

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
		auto peerOpt = [&]() { a.peerOnly.push_back(arg); };

		if (arg == "-h" || arg == "--help")            a.help = true;
		else if (arg == "--version")                   a.version = true;
		else if (arg == "-v" || arg == "--verbose")    a.verbose = true;
		else if (arg == "--json")                      a.json = true;
		else if (arg == "--no-color")                  a.color = ColorMode::Never;
		else if (arg == "-4" || arg == "--ipv4")       a.detect.family = AF_INET;
		else if (arg == "-6" || arg == "--ipv6")       a.detect.family = AF_INET6;
		else if (arg == "-s" || arg == "--server")     a.serverSpecs.push_back(need());
		else if (arg == "-p" || arg == "--port")
			a.defaultPort = static_cast<uint16_t>(parseInt(arg, need(), 1, 65535));
		else if (arg == "-t" || arg == "--timeout")
			a.detect.timing.timeoutMs = parseInt(arg, need(), 100, 30000);
		// peer mode
		else if (arg == "-c" || arg == "--code")       { peerOpt(); a.peer.peerCode = need(); }
		else if (arg == "-l" || arg == "--local-port") {
			peerOpt();
			a.peer.localPort = static_cast<uint16_t>(parseInt(arg, need(), 1, 65535));
		}
		else if (arg == "--no-detect")                 { peerOpt(); a.peer.detect = false; }
		else if (arg == "--no-lan")                    { peerOpt(); a.peer.allowLan = false; }
		else if (arg == "--pings")                     { peerOpt(); a.peer.pings = parseInt(arg, need(), 1, 10000); }
		else if (arg == "--interval")                  { peerOpt(); a.peer.intervalMs = parseInt(arg, need(), 10, 10000); }
		else if (arg == "--punch-time")                { peerOpt(); a.peer.punchSecs = parseInt(arg, need(), 5, 3600); }
		else if (arg == "--spray")                     { peerOpt(); a.peer.spray = parseInt(arg, need(), 0, 250); }
		else
			throw UsageError("unknown option: " + arg);
	}

	if (!a.peerMode && !a.peerOnly.empty())
		throw UsageError(a.peerOnly.front() + " only applies to 'nat_check peer'");

	for (const auto& spec : a.serverSpecs) {
		StunServer s{"", a.defaultPort};
		if (!splitHostPort(spec, s.host, s.port) || s.host.empty())
			throw UsageError("--server: cannot parse '" + spec + "' (use host or host:port)");
		a.detect.extraServers.push_back(s);
	}
	a.peer.family       = a.detect.family;
	a.peer.extraServers = a.detect.extraServers;
	a.peer.timing       = a.detect.timing;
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

	if (args.help) {
		if (args.peerMode) printPeerUsage(argv[0]);
		else printUsage(argv[0]);
		return 0;
	}
	if (args.version) { std::cout << "nat_check " NATCHECK_VERSION "\n"; return 0; }

	return args.peerMode ? runPeerMode(args) : runDetect(args);
}
