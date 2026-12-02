// `nat_check peer` — test a direct UDP path between two networks.
#pragma once

#include <iosfwd>
#include <string>
#include <vector>

#include "nat_detector.hpp"
#include "peer_proto.hpp"

struct PeerOptions {
	int                     family = AF_INET;
	std::vector<StunServer> extraServers;
	StunTiming              timing;
	std::ostream*           log = nullptr;    // verbose trace, or nullptr
	std::ostream*           ui  = nullptr;    // progress + prompts (stdout or stderr)
	bool                    detect      = true; // run full NAT detection first
	uint16_t                localPort   = 0;    // 0 = ephemeral
	std::string             peerCode;           // skip the prompt when set
	int                     pings       = 20;
	int                     intervalMs  = 100;
	int                     punchSecs   = 60;   // give up hole punching after this
	int                     spray       = -1;   // -1 = auto (16 if peer is Symmetric)
	bool                    allowLan    = true;
};

struct PeerReport {
	bool           detectRan = false;
	NatCheckResult detect;
	PeerInfo       me;
	std::string    myCode;

	bool           havePeer = false;  // peer info known (from its code or a probe)
	bool           peerFromCode = false;
	PeerInfo       peer;
	P2PPrediction  prediction;
	int            targets = 0;

	bool           inbound  = false;  // peer → me works
	bool           outbound = false;  // me → peer works (peer confirmed)
	StunAddress    peerAddr;          // where the peer's packets came from
	std::string    path;              // "public", "lan", "predicted", "peer-reflexive"
	int            connectMs = -1;    // from start of punching to both directions

	PeerStats      mine;
	bool           gotTheirs = false;
	PeerStats      theirs;
};

// Shared with the group test.
uint64_t nowUs();          // monotonic clock
uint32_t randomToken();    // random, never 0
class UdpSocket;
// Asks STUN servers with distinct IPs, one after another, for this socket's
// public mapping: sets me.publicAddr, symmetricMapping and portDelta, and
// `keepalive` to the server that answered last. Throws if none answers.
void discoverMapping(UdpSocket& sock, const PeerOptions& opt, PeerInfo& me,
                     StunAddress& keepalive);

// Runs the whole flow; throws std::runtime_error on fatal errors.
PeerReport runPeer(const PeerOptions& opt);

void printPeerReport(const PeerReport& r);
class JsonWriter;
void writePeerJson(JsonWriter& j, const PeerReport& r);
