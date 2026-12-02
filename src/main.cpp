// NAT Type Checker for Linux — CLI entry point.
//
// Detects the local NAT type by speaking STUN (RFC 3489 / 5389 / 5780) to a
// pool of public STUN servers. See README.md for protocol details.

#include "colors.hpp"
#include "json.hpp"
#include "nat_detector.hpp"
#include "output.hpp"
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
	DetectOptions            detect;
	std::vector<std::string> serverSpecs;
	uint16_t                 defaultPort = 3478;
	bool                     verbose     = false;
	bool                     json        = false;
	ColorMode                color       = ColorMode::Auto;
	bool                     help        = false;
	bool                     version     = false;
};

Args parseArgs(int argc, char** argv) {
	Args a;
	for (int i = 1; i < argc; ++i) {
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
		else
			throw UsageError("unknown option: " + arg);
	}

	for (const auto& spec : a.serverSpecs) {
		StunServer s{"", a.defaultPort};
		if (!splitHostPort(spec, s.host, s.port) || s.host.empty())
			throw UsageError("--server: cannot parse '" + spec + "' (use host or host:port)");
		a.detect.extraServers.push_back(s);
	}
	return a;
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

	if (args.help)    { printUsage(argv[0]); return 0; }
	if (args.version) { std::cout << "nat_check " NATCHECK_VERSION "\n"; return 0; }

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
	const StunServerList& pools = defaultServers(args.detect.family);
	std::cout << CLR_BOLD "  STUN servers : " CLR_RESET
		<< pools.mapping.size() << " for mapping, " << pools.change.size()
		<< " for filtering tests (see --help)\n";
	for (const auto& s : args.detect.extraServers)
		std::cout << CLR_BOLD "  Custom       : " CLR_RESET << s.host << ":" << s.port << "\n";
	std::cout << CLR_BOLD "  IP version   : " CLR_RESET
		<< (args.detect.family == AF_INET6 ? "IPv6" : "IPv4") << "\n";
	std::cout << CLR_BOLD "  Timeout      : " CLR_RESET << args.detect.timing.timeoutMs << " ms\n";
	std::cout << "\n  Running detection..." << std::endl;

	try {
		printResult(checkNat(args.detect));
	} catch (const std::exception& ex) {
		std::cerr << CLR_RED "\nError: " << ex.what() << CLR_RESET "\n";
		return kExitError;
	}
	return 0;
}
