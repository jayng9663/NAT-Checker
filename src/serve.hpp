// `nat_check serve` — introduction server for group tests.
//
// Members of a group connect out to it, so it works even when every member is
// behind a strict NAT. It only introduces members to each other and passes
// their results around; the test traffic itself goes directly between them.
#pragma once

#include <cstdint>
#include <iosfwd>

#include "group_proto.hpp"

struct ServeOptions {
	int           family = AF_INET;
	uint16_t      port   = kDefaultServePort;
	std::ostream* log    = nullptr; // every datagram, or nullptr
	std::ostream* ui     = nullptr; // rooms opening, members joining
};

// Runs until the process is stopped; throws std::runtime_error if the port
// cannot be bound.
void runServer(const ServeOptions& opt);
