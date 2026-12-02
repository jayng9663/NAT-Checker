// `nat_check group` — a chat room that is also a live test of every direct
// path between up to 8 networks.
//
// One member opens a room, the others join with its code; anyone can join or
// leave at any time. With an introduction server (`--server-addr`, see
// serve.hpp) the code is a short room code like K7Q-4M2 and nobody pastes
// anything back. Without one, the host coordinates and its code is a long
// NC1- group code; if the host is behind a strict NAT, it pastes each
// joiner's code so its NAT lets the joiner in.
//
// Every member hole-punches to every other as they join and keeps a light
// ping (one a second) running on each direct link. Chat lines go directly to
// each member; to a member without a direct path they go through the
// coordinator. `/status` shows the current RTT, jitter and one-way loss of
// every pair, merged from everyone's results.
#pragma once

#include <map>
#include <string>
#include <vector>

#include "group_proto.hpp"
#include "peer.hpp"

struct GroupOptions {
	PeerOptions peer;        // detection, local port, punch time, spray, LAN, log, ui
	std::string join;        // room code or NC1- group code; empty = open a room
	std::string serverAddr;  // host[:port] of a `nat_check serve`
	std::string name;        // shown to the others; default: this machine's host name
	int         durationSecs = 0; // leave after this long (0: when the user leaves);
	                              // with it, the end of stdin does not mean leave
};

struct GroupReport {
	bool           detectRan = false;
	NatCheckResult detect;
	bool           host      = false;
	bool           viaServer = false;
	std::string    inviteCode;  // what joiners use: room code or NC1- group code
	std::string    myCode;      // own NC1- code, for a strict server-less host to paste
	uint32_t       myToken = 0;

	std::vector<GroupMember>         members; // in the room now, host / first member first
	std::map<uint32_t, MemberReport> reports; // latest results, by member token
	std::map<uint32_t, uint64_t>     reportAgeMs;
	std::vector<PairResult>          pairs;
	std::vector<bool>                connecting; // per pair: still punching, not failed
	bool           complete = false; // results from every member
};

// Runs until the user leaves (/quit, Ctrl-C, Ctrl-D or end of input) and
// returns the last status. Throws std::runtime_error on fatal errors.
GroupReport runGroup(const GroupOptions& opt);

bool groupAllConnected(const GroupReport& r);
void printGroupStatus(std::ostream& os, const GroupReport& r);
class JsonWriter;
void writeGroupJson(JsonWriter& j, const GroupReport& r);
