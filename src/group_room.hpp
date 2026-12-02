// The coordinator side of a group test: who is in the room, whether it has
// started, and whose results have arrived. No I/O: messages go in, the
// datagrams to send come out. Used by `nat_check serve` (one Room per room
// code) and by a `nat_check group` host without a server.
#pragma once

#include <cstdint>
#include <vector>

#include "group_proto.hpp"

struct Outgoing {
	uint32_t             toToken = 0; // the member it is for
	StunAddress          to;          // invalid for the local (host) member
	std::vector<uint8_t> data;
};

class Room {
public:
	// `coordToken` signs everything this room sends. `family` is the IP
	// version every member must use.
	Room(uint32_t id, uint32_t coordToken, uint32_t creator, int family);

	// The host's own member when the host coordinates: it never sends
	// datagrams to itself, so its packets come out with an invalid address.
	void addLocal(const GroupMember& m, uint64_t nowMs);

	std::vector<Outgoing> onMessage(const GroupMsg& m, const StunAddress& from, uint64_t nowMs);
	// Call every few seconds: re-sends the member list (it doubles as a
	// keepalive) and drops members that went quiet. Members may join at any
	// time; start() is optional and only stops further joins.
	std::vector<Outgoing> tick(uint64_t nowMs);
	std::vector<Outgoing> start(uint64_t nowMs);

	uint32_t id() const { return id_; }
	uint32_t coordToken() const { return coordToken_; }
	uint32_t creator() const { return creator_; }
	bool     started() const { return started_; }
	size_t   size() const { return members_.size(); }
	uint64_t lastActivityMs() const { return lastActivity_; }
	// Every member holds every member's report.
	bool     allComplete() const;
	std::vector<GroupMember> members() const;

private:
	struct Entry {
		GroupMember  m;
		StunAddress  addr;
		bool         local    = false;
		uint64_t     lastSeen = 0;
		bool         reported = false;
		MemberReport report;
		uint8_t      have     = 0;
	};

	Entry* find(uint32_t token);
	Outgoing make(const Entry& to, GroupMsg msg) const;
	void broadcastMembers(std::vector<Outgoing>& out) const;

	uint32_t id_, coordToken_, creator_;
	int      family_;
	bool     started_ = false;
	uint64_t lastActivity_ = 0;
	std::vector<Entry> members_; // join order; the creator first
};
