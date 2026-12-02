// `nat_check group` — test every pair in a group of up to 8 networks at once.
//
// One member hosts, the others join with a short code. With an introduction
// server (`--server-addr`, see serve.hpp) the code is a room code like
// K7Q-4M2 and nobody has to paste anything back. Without one, the host
// coordinates and its code is a long NC1- group code; if the host is behind
// a strict NAT, it pastes each joiner's code so its NAT lets the joiner in.
// The host presses Enter to start; every member then hole-punches to every
// other, measures each direct link, and gets everyone's results.
#pragma once

#include <functional>
#include <map>
#include <string>
#include <vector>

#include "group_proto.hpp"
#include "peer.hpp"

struct GroupOptions {
	PeerOptions peer;        // detection, ports, pings, interval, punch time, spray, LAN
	std::string join;        // room code or NC1- group code; empty = host a group
	std::string serverAddr;  // host[:port] of a `nat_check serve`
	std::string name;        // shown to the others; default: this machine's host name
	// After the results: chat with the members that connected (stdin lines,
	// sent directly to each of them as plain text). onResult runs first, so
	// the results are on screen before the chat opens.
	bool        chat = false;
	std::function<void(const struct GroupReport&)> onResult;
};

struct GroupReport {
	bool           detectRan = false;
	NatCheckResult detect;
	bool           host      = false;
	bool           viaServer = false;
	std::string    inviteCode;  // what joiners use: room code or NC1- group code
	std::string    myCode;      // own NC1- code, for a strict server-less host to paste
	uint32_t       myToken = 0;

	std::vector<GroupMember>         members; // as the group started, host first
	std::map<uint32_t, MemberReport> reports; // by member token
	std::vector<PairResult>          pairs;
	bool           complete = false; // everyone's results arrived
};

// Runs the whole flow; throws std::runtime_error on fatal errors.
GroupReport runGroup(const GroupOptions& opt);

bool groupAllConnected(const GroupReport& r);
void printGroupReport(const GroupReport& r);
class JsonWriter;
void writeGroupJson(JsonWriter& j, const GroupReport& r);
