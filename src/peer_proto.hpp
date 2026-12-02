// Peer-to-peer test: wire formats and pure logic (no I/O), unit-tested.
//
// Two people on different networks each run `nat_check peer`, swap the short
// "peer codes" it prints (by chat, mail, ...) and both hole-punch towards each
// other at the same time. Nothing is relayed through a third party.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <sys/socket.h>

#include "address.hpp"
#include "nat_detector.hpp"

// ── Peer code ──────────────────────────────────────────────────────────────
// What one side tells the other. Encoded as "NC1-" + Crockford base32 (no
// I/L/O/U, case-insensitive, dashes and spaces ignored) with a 16-bit CRC so
// a mangled paste is rejected instead of punching at the wrong address.

struct PeerInfo {
	int         family           = AF_INET;
	NatType     natType          = NatType::Unknown;
	bool        symmetricMapping = false; // mapping differed between 2 STUN servers
	uint32_t    token            = 0;     // random session id, authenticates packets
	StunAddress publicAddr;               // last mapping seen by STUN
	StunAddress localAddr;                // LAN address:port (may be invalid)
	int16_t     portDelta        = 0;     // last mapped port minus the one before
	bool        groupHost        = false; // code invites to `nat_check group --join`
};

std::string encodePeerCode(const PeerInfo& p);
// Accepts the code with or without surrounding text ("Your code: NC1-..."),
// in any case, with any dashes/spaces. On failure returns false and sets err.
bool decodePeerCode(const std::string& text, PeerInfo& out, std::string& err);

// The binary form inside a code (without its check), also carried in group
// messages. packedPeerInfoSize() reads the flags to give the expected length
// (0 if `len` is too short to tell).
std::vector<uint8_t> packPeerInfo(const PeerInfo& p);
size_t packedPeerInfoSize(const uint8_t* b, size_t len);
bool unpackPeerInfo(const uint8_t* b, size_t len, PeerInfo& out, std::string& err);

// ── Wire messages ──────────────────────────────────────────────────────────
// Every datagram: "NCPT" | ver(1) | type(1) | flags(1) | 0 | from(4) | to(4) | body
// `from`/`to` are the session tokens; anything not addressed to our token is
// ignored, so stray traffic and other sessions can't interfere.

enum class MsgType : uint8_t { Probe = 1, Ping = 2, Pong = 3, Result = 4 };

static constexpr uint8_t kMsgFlagHeard = 0x01; // "your packets reach me"

struct PeerStats {
	uint32_t pingsSent     = 0; // pings I sent
	uint32_t pongsReceived = 0; // replies to my pings
	uint32_t pingsReceived = 0; // pings the peer sent that reached me
	uint32_t rttMinUs = 0, rttAvgUs = 0, rttMaxUs = 0;
	uint32_t jitterUs = 0;      // mean |RTT[i] - RTT[i-1]|
};

struct PeerMsg {
	MsgType   type    = MsgType::Probe;
	uint8_t   flags   = 0;
	uint32_t  from    = 0;
	uint32_t  to      = 0;
	uint8_t   natType = 0;  // Probe: sender's NatType
	uint32_t  seq     = 0;  // Probe / Ping / Pong
	uint64_t  timeUs  = 0;  // Ping / Pong: sender's clock, echoed back
	PeerStats stats;        // Result
};

std::vector<uint8_t> encodeMsg(const PeerMsg& m);
bool decodeMsg(const uint8_t* buf, size_t len, PeerMsg& out);

// RTT samples (µs) → min / avg / max / jitter (the counters are left alone).
void fillRttStats(const std::vector<uint32_t>& rttUs, PeerStats& s);

// ── Planning ───────────────────────────────────────────────────────────────

enum class P2PVerdict { Easy, Likely, Difficult, Unlikely, Impossible };
const char* p2pVerdictId(P2PVerdict v);   // "easy", "likely", ...
const char* p2pVerdictName(P2PVerdict v); // "Easy", "Likely", ...

struct P2PPrediction {
	P2PVerdict  verdict = P2PVerdict::Likely;
	std::string reason;
};

// Expected outcome for these two sides. An Unknown NAT type (detection
// skipped) is treated as Symmetric if its mapping varied, else Port Restricted.
P2PPrediction predictP2P(const PeerInfo& a, const PeerInfo& b);

struct PunchTarget {
	StunAddress addr;
	const char* kind; // "public", "lan", "predicted"
};

// Addresses to send probes to. LAN addresses are only used when both sides
// share a public IP (same NAT), so we never spray someone else's LAN. When the
// peer's mapping is symmetric, ports predicted from its delta are added, plus
// `spray` ports either side of the first prediction. Capped at 256 targets.
std::vector<PunchTarget> buildTargets(const PeerInfo& me, const PeerInfo& peer,
                                      int spray, bool allowLan);
