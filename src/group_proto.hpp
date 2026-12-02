// Group test: wire formats and pure logic (no I/O), unit-tested.
//
// Up to kMaxGroup members test every pair between them at once. One machine
// coordinates: either a `nat_check serve` introduction server, or the host
// itself. The coordinator only introduces members and shares their results;
// all test traffic (the pair Probe / Ping / Pong / Result messages from
// peer_proto.hpp) goes directly between members.
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "peer_proto.hpp"

constexpr size_t   kMaxGroup       = 8;
constexpr size_t   kMaxNameLen     = 16;
constexpr uint16_t kDefaultServePort = 3480;

// ── Messages ───────────────────────────────────────────────────────────────
// Same 16-byte header as the pair messages ("NCPT", version, type, flags, 0,
// from token, to token); the types continue after Result.

enum class GroupType : uint8_t {
	Hello   = 5,  // member → coordinator: join / I'm still here
	Welcome = 6,  // coordinator → member: you're in (from = coordinator token)
	Members = 7,  // coordinator → member: everyone in the room, and started?
	Start   = 8,  // host → server: start the test
	Report  = 9,  // member → coordinator, coordinator → member: one member's results
	Reject  = 10, // coordinator → member: cannot join
	Chat    = 11, // member → member, direct: a chat line (plain text, not encrypted)
	ChatAck = 12, // member → member: got chat line `chatId`
	Bye     = 13, // member → member and → coordinator: leaving the room
	Relay   = 14, // member → coordinator: pass `relayData` (a Chat, ChatAck or
	              // Bye) on to `relayTarget`, which has no direct path to us
};

constexpr size_t kMaxChatText = 400; // bytes of UTF-8

static constexpr uint8_t kHelloCreate = 0x02; // Hello flag: create a new room
static constexpr uint8_t kReportRelays = 0x04; // Report flag: this member relays chat for others

enum class RejectReason : uint8_t { NoRoom = 1, Full = 2, Started = 3, Family = 4, Busy = 5 };
const char* rejectText(RejectReason r);

// How a pair link was found: the PunchTarget kind, or the address the peer's
// packets actually came from.
enum class PathKind : uint8_t { None = 0, Public = 1, Lan = 2, Predicted = 3, Reflexive = 4 };
const char* pathKindId(PathKind k);        // "public", ..., "peer-reflexive", "" for None
PathKind    pathKindFromId(const std::string& id);

struct GroupMember {
	PeerInfo    info;
	std::string name;
};

// One member's view of its link to another member.
struct LinkReport {
	uint32_t  peer      = 0;     // the other member's token
	bool      inbound   = false; // its packets reach me
	bool      outbound  = false; // it confirmed mine reach it
	bool      measured  = false; // pings were exchanged
	PathKind  path      = PathKind::None;
	int       connectMs = -1;
	PeerStats stats;             // my pings to it, and its pings that reached me
	// Of its recent pings, how many should have reached me (its highest
	// sequence number seen, within the window). With stats.pingsReceived
	// this gives the loss on its way to me.
	uint32_t  pingsExpected = 0;
};

struct MemberReport {
	uint32_t                member = 0;
	std::vector<LinkReport> links;
	const LinkReport* find(uint32_t peer) const;
};

struct GroupMsg {
	GroupType    type  = GroupType::Hello;
	uint8_t      flags = 0;
	uint32_t     from  = 0;
	uint32_t     to    = 0;
	uint32_t     room  = 0;
	GroupMember  self;                 // Hello
	bool         started = false;      // Members
	std::vector<GroupMember> members;  // Members
	uint8_t      have = 0;             // Report: how many reports the sender holds
	MemberReport report;               // Report
	RejectReason reason = RejectReason::NoRoom; // Reject
	uint32_t     chatId = 0;           // Chat, ChatAck
	std::string  text;                 // Chat
	uint32_t     relayTarget = 0;      // Relay
	std::vector<uint8_t> relayData;    // Relay: one encoded member message
};

std::vector<uint8_t> encodeGroupMsg(const GroupMsg& m);
bool decodeGroupMsg(const uint8_t* buf, size_t len, GroupMsg& out);

// Printable ASCII only, at most kMaxNameLen characters: names come from the
// network and end up on the terminal.
std::string sanitizeName(const std::string& s);

// Chat text from the network: valid UTF-8 only, no control characters (C0,
// DEL, C1; a tab becomes a space), at most kMaxChatText bytes, cut on a
// character boundary. Invalid bytes are dropped.
std::string sanitizeText(const std::string& s);

// ── Room codes ─────────────────────────────────────────────────────────────
// A server room is a random 30-bit number, shown as six Crockford base32
// characters: "K7Q-4M2". Case, dashes and spaces are ignored when reading.
std::string encodeRoomCode(uint32_t room);
bool decodeRoomCode(const std::string& text, uint32_t& room);

// ── Results ────────────────────────────────────────────────────────────────

struct PairResult {
	size_t     a = 0, b = 0;           // indexes into the member list, a < b
	bool       aToB = false;           // a's packets reach b
	bool       bToA = false;
	bool       measured = false;       // pings went both ways
	PathKind   path = PathKind::None;  // as seen by a (else b)
	P2PPrediction prediction;
	// Round trips, -1 when not measured: a's pings to b, b's pings to a.
	int64_t    rttAbUs = -1, rttBaUs = -1, jitterUs = -1;
	int        lossAbPct = -1, lossBaPct = -1; // one way, recent pings; -1 when unknown
	int        via = -1;               // when they can't reach each other directly: the
	                                   // member both reach with the lowest total RTT
	bool       missingReport = false;  // a's or b's report never arrived

	bool connected() const { return aToB && bToA; }
};

int lossPct(uint32_t sent, uint32_t got);

// A working link without a round trip yet counts as this slow when choosing
// a relay, so a measured link is preferred.
constexpr int64_t kUnmeasuredRttUs = 1000000;

// Combines every member's report into one result per pair.
std::vector<PairResult> analyzePairs(const std::vector<GroupMember>& members,
                                     const std::map<uint32_t, MemberReport>& reports);
