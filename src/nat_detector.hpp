// NAT type detection (RFC 3489 algorithm + RFC 5780 behavior discovery).
#pragma once

#include <iosfwd>
#include <string>
#include <vector>

#include <sys/socket.h>

#include "stun.hpp"
#include "stun_client.hpp"

enum class NatType {
	Unknown,
	UdpBlocked,
	OpenInternet,
	SymmetricUdpFirewall,
	FullCone,
	RestrictedCone,
	PortRestrictedCone,
	Symmetric
};

const char* natTypeName(NatType t);
const char* natTypeId(NatType t);   // stable machine id, e.g. "port-restricted"
const char* natTypeColor(NatType t);
const char* natTypeDescription(NatType t);
bool        natTypeFromId(const std::string& id, NatType& out);

// Outcome of one CHANGE-REQUEST filtering test (RFC 3489 Test II / III).
enum class TestOutcome {
	NotRun,   // not needed for the result
	Passed,   // a reply arrived from the changed address
	Failed,   // no reply, and the changed address is known to be alive
	Untested  // no usable server, or the changed address could not be verified
};
const char* testOutcomeId(TestOutcome o);

// Result of probing a single STUN server.
struct ServerProbe {
	StunServer  server;
	std::string resolvedIp;  // the IP every request to this server is sent to
	bool        reachable = false;
	StunAddress mappedAddr;
	StunAddress altAddr;     // CHANGED-ADDRESS (RFC 3489) or OTHER-ADDRESS (RFC 5780)
	bool        rfc5780   = false; // altAddr came from OTHER-ADDRESS
	std::string software;
	int         latencyMs = 0;
};

// Full NAT check result.
struct NatCheckResult {
	NatType                  type = NatType::Unknown;
	int                      family = AF_INET;
	StunAddress              publicAddr;
	StunAddress              localAddr;
	std::vector<ServerProbe> probes;
	int                      distinctMappings = 0; // reachable probes compared
	TestOutcome              test2 = TestOutcome::NotRun; // change IP + port
	TestOutcome              test3 = TestOutcome::NotRun; // change port
	int                      timeMs = 0;
	// True when the type was measured. False when filtering could not be
	// fully tested: the type is then the most cautious one consistent with
	// what was measured.
	bool                     filteringTested = false;
};

struct StunServerList {
	std::vector<StunServer> mapping;  // any RFC 5389 server
	std::vector<StunServer> change;   // RFC 3489 / 5780 servers with a 2nd address
};

// Built-in server pools for `family` (AF_INET / AF_INET6).
const StunServerList& defaultServers(int family);

struct DetectOptions {
	int                     family = AF_INET;
	std::vector<StunServer> extraServers;  // tried first (e.g. --server)
	StunTiming              timing;
	std::ostream*           log = nullptr; // verbose output, or nullptr
};

// Run the full NAT detection on a fresh socket.
NatCheckResult checkNat(const DetectOptions& opt);
