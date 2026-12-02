// Concurrent STUN Binding transactions over one UDP socket.
//
// Every request gets its own random transaction ID, so replies are matched by
// ID, not by arrival order: late replies to an earlier request, or stray
// datagrams, never get mistaken for an answer.
#pragma once

#include <iosfwd>
#include <string>
#include <vector>

#include "stun.hpp"
#include "udp_socket.hpp"

struct StunTiming {
	int timeoutMs = 2000; // give up on a transaction after this long
	int rtoMs     = 250;  // first retransmit; doubles each time, capped at 1 s
};

struct StunTransaction {
	// Inputs
	std::string label;            // for logs only (usually the hostname)
	StunAddress server;           // numeric address the request is sent to
	uint32_t    changeFlags = 0;  // CHANGE_IP / CHANGE_PORT (RFC 3489 / 5780)

	// Outputs
	bool         answered = false;
	StunResponse resp;            // valid when answered; resp.senderAddr is the
	                              // address the reply actually came from
	int          rttMs = 0;       // from the first send to the reply
};

// Run all transactions concurrently until each is answered or timed out.
// `log`, when non-null, receives one line per send / reply / timeout.
void runTransactions(UdpSocket& sock, std::vector<StunTransaction>& txs,
                     const StunTiming& timing, std::ostream* log);

// Convenience: a single transaction.
StunTransaction runTransaction(UdpSocket& sock, const std::string& label,
                               const StunAddress& server, uint32_t changeFlags,
                               const StunTiming& timing, std::ostream* log);
