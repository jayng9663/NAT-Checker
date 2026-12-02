#include "serve.hpp"

#include "colors.hpp"
#include "group_room.hpp"
#include "peer.hpp"
#include "udp_socket.hpp"

#include <ostream>
#include <map>

namespace {

constexpr size_t   kMaxRooms   = 4096;
constexpr uint64_t kRoomIdleMs = 10 * 60 * 1000;

uint64_t nowMs() { return nowUs() / 1000; }

} // namespace

void runServer(const ServeOptions& opt) {
	std::ostream& ui = *opt.ui;
	UdpSocket sock(opt.family);
	sock.bind(opt.port);
	ui << "  Listening on UDP port " << sock.localPort() << " ("
		<< (opt.family == AF_INET6 ? "IPv6" : "IPv4") << ")\n"
		<< "  Members join with: nat_check group --server-addr <this host>:" << sock.localPort()
		<< "\n  Make sure the firewall lets UDP in on this port. Ctrl-C stops the server.\n\n"
		<< std::flush;

	std::map<uint32_t, Room>     rooms;
	std::map<uint32_t, uint32_t> byCreator; // creator token → room id

	auto send = [&](const std::vector<Outgoing>& out) {
		for (const auto& o : out)
			if (o.to.valid) sock.sendTo(o.data, o.to);
	};
	auto roomTag = [](uint32_t id) { return std::string("room ") + encodeRoomCode(id); };

	uint64_t nextTick = nowMs() + 1000;
	uint8_t buf[1500];
	for (;;) {
		uint64_t now = nowMs();
		if (now >= nextTick) {
			for (auto it = rooms.begin(); it != rooms.end();) {
				Room& r = it->second;
				if (r.size() == 0 || now - r.lastActivityMs() > kRoomIdleMs) {
					ui << "  " << roomTag(r.id()) << " closed (" << (r.size() ? "idle" : "empty")
						<< ")\n" << std::flush;
					byCreator.erase(r.creator());
					it = rooms.erase(it);
					continue;
				}
				size_t before = r.size();
				send(r.tick(now));
				if (r.size() < before)
					ui << "  " << roomTag(r.id()) << ": " << before - r.size()
						<< " member(s) went quiet and left\n" << std::flush;
				++it;
			}
			nextTick = now + 1000;
		}

		StunAddress from;
		ssize_t n = sock.recvFrom(buf, sizeof(buf), static_cast<int>(nextTick - now), from);
		GroupMsg m;
		if (n <= 0 || !decodeGroupMsg(buf, static_cast<size_t>(n), m)) continue;
		now = nowMs();
		if (opt.log)
			*opt.log << CLR_BLUE "  ← type " << static_cast<int>(m.type) << " from "
				<< from.str() << " room " << encodeRoomCode(m.room) << "\n" CLR_RESET;

		auto reject = [&](RejectReason why) {
			GroupMsg r;
			r.type   = GroupType::Reject;
			r.to     = m.from;
			r.room   = m.room;
			r.reason = why;
			sock.sendTo(encodeGroupMsg(r), from);
		};

		Room* room = nullptr;
		if (m.type == GroupType::Hello && (m.flags & kHelloCreate)) {
			auto c = byCreator.find(m.from);
			if (c != byCreator.end()) {
				room = &rooms.at(c->second);
			} else {
				if (rooms.size() >= kMaxRooms || m.from == 0) { reject(RejectReason::Busy); continue; }
				if (m.self.info.family != opt.family) { reject(RejectReason::Family); continue; }
				uint32_t id = 0;
				while (id == 0 || rooms.count(id)) id = randomToken() & 0x3fffffffu;
				room = &rooms.emplace(id, Room(id, randomToken(), m.from, opt.family)).first->second;
				byCreator[m.from] = id;
				ui << "  " << roomTag(id) << " opened by " << m.self.name << " ("
					<< from.str() << ")\n" << std::flush;
			}
		} else {
			auto it = rooms.find(m.room);
			if (it == rooms.end()) {
				if (m.type == GroupType::Hello) reject(RejectReason::NoRoom);
				continue;
			}
			room = &it->second;
			if (m.to != room->coordToken() && !(m.type == GroupType::Hello && m.to == 0)) continue;
		}

		const size_t before  = room->size();
		send(room->onMessage(m, from, now));
		if (room->size() > before)
			ui << "  " << roomTag(room->id()) << ": " << m.self.name << " (" << from.str()
				<< ") joined [" << room->size() << "/" << kMaxGroup << "]\n" << std::flush;
		if (room->size() < before)
			ui << "  " << roomTag(room->id()) << ": a member left [" << room->size() << "/"
				<< kMaxGroup << "]\n" << std::flush;
	}
}
