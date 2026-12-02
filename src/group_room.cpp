#include "group_room.hpp"

namespace {
constexpr uint64_t kQuietDropMs = 20000; // a member silent this long has left
}

Room::Room(uint32_t id, uint32_t coordToken, uint32_t creator, int family)
	: id_(id), coordToken_(coordToken), creator_(creator), family_(family) {}

void Room::addLocal(const GroupMember& m, uint64_t nowMs) {
	Entry e;
	e.m        = m;
	e.local    = true;
	e.lastSeen = nowMs;
	members_.push_back(e);
	lastActivity_ = nowMs;
}

Room::Entry* Room::find(uint32_t token) {
	for (auto& e : members_)
		if (e.m.info.token == token) return &e;
	return nullptr;
}

Outgoing Room::make(const Entry& to, GroupMsg msg) const {
	msg.from = coordToken_;
	msg.to   = to.m.info.token;
	msg.room = id_;
	Outgoing o;
	o.toToken = to.m.info.token;
	if (!to.local) o.to = to.addr;
	o.data = encodeGroupMsg(msg);
	return o;
}

std::vector<GroupMember> Room::members() const {
	std::vector<GroupMember> out;
	for (const auto& e : members_) out.push_back(e.m);
	return out;
}

void Room::broadcastMembers(std::vector<Outgoing>& out) const {
	GroupMsg msg;
	msg.type    = GroupType::Members;
	msg.started = started_;
	msg.members = members();
	for (const auto& e : members_) out.push_back(make(e, msg));
}

bool Room::allComplete() const {
	for (const auto& e : members_)
		if (e.have < members_.size()) return false;
	return !members_.empty();
}

std::vector<Outgoing> Room::start(uint64_t nowMs) {
	std::vector<Outgoing> out;
	lastActivity_ = nowMs;
	if (!started_) {
		started_ = true;
		broadcastMembers(out);
	}
	return out;
}

std::vector<Outgoing> Room::onMessage(const GroupMsg& m, const StunAddress& from, uint64_t nowMs) {
	std::vector<Outgoing> out;
	Entry* sender = find(m.from);

	switch (m.type) {
		case GroupType::Hello: {
			auto reject = [&](RejectReason why) {
				Entry tmp;
				tmp.m    = m.self;
				tmp.addr = from;
				GroupMsg r;
				r.type   = GroupType::Reject;
				r.reason = why;
				out.push_back(make(tmp, r));
			};
			if (m.self.info.token != m.from || m.from == 0) break;
			if (!sender) {
				if (started_)                       { reject(RejectReason::Started); break; }
				if (members_.size() >= kMaxGroup)   { reject(RejectReason::Full); break; }
				if (m.self.info.family != family_)  { reject(RejectReason::Family); break; }
				Entry e;
				e.m = m.self;
				members_.push_back(e);
				sender = &members_.back();
				sender->addr     = from;
				sender->lastSeen = nowMs;
				GroupMsg w;
				w.type = GroupType::Welcome;
				out.push_back(make(*sender, w));
				broadcastMembers(out);
			} else {
				if (!sender->local) sender->addr = from;
				sender->lastSeen = nowMs;
				GroupMsg w;
				w.type = GroupType::Welcome;
				out.push_back(make(*sender, w));
			}
			lastActivity_ = nowMs;
			break;
		}
		case GroupType::Start:
			if (sender && m.from == creator_) {
				sender->lastSeen = nowMs;
				auto o = start(nowMs);
				out.insert(out.end(), o.begin(), o.end());
				if (o.empty()) broadcastMembers(out); // already started: confirm again
			}
			break;
		case GroupType::Report: {
			if (!sender || m.report.member != m.from) break;
			sender->lastSeen = nowMs;
			if (!sender->local) sender->addr = from;
			sender->report   = m.report;
			sender->reported = true;
			sender->have     = m.have;
			lastActivity_    = nowMs;
			// Pass it on to everyone else, and catch the sender up on the
			// reports it is missing.
			GroupMsg fwd;
			fwd.type   = GroupType::Report;
			fwd.report = m.report;
			for (const auto& e : members_)
				if (&e != sender) out.push_back(make(e, fwd));
			if (m.have < members_.size()) {
				for (const auto& e : members_) {
					if (&e == sender || !e.reported) continue;
					GroupMsg r;
					r.type   = GroupType::Report;
					r.report = e.report;
					out.push_back(make(*sender, r));
				}
			}
			break;
		}
		case GroupType::Bye:
			// Leaving the room (the host's own Bye never reaches here).
			if (sender && !sender->local) {
				members_.erase(members_.begin() + (sender - members_.data()));
				lastActivity_ = nowMs;
				broadcastMembers(out);
			}
			break;
		case GroupType::Relay: {
			// Chat between members without a direct path. Only whole member
			// messages from the sender itself, to another member, are passed on.
			Entry* target = find(m.relayTarget);
			GroupMsg inner;
			if (!sender || !target || target == sender) break;
			if (!decodeGroupMsg(m.relayData.data(), m.relayData.size(), inner)) break;
			if (inner.type != GroupType::Chat && inner.type != GroupType::ChatAck &&
				inner.type != GroupType::Bye) break;
			if (inner.from != m.from || inner.to != m.relayTarget) break;
			sender->lastSeen = nowMs;
			if (!sender->local) sender->addr = from;
			Outgoing o;
			o.toToken = target->m.info.token;
			if (!target->local) o.to = target->addr;
			o.data = m.relayData;
			out.push_back(o);
			break;
		}
		default:
			break;
	}
	return out;
}

std::vector<Outgoing> Room::tick(uint64_t nowMs) {
	std::vector<Outgoing> out;
	size_t before = members_.size();
	for (size_t i = 0; i < members_.size();) {
		const Entry& e = members_[i];
		if (!e.local && nowMs - e.lastSeen > kQuietDropMs)
			members_.erase(members_.begin() + static_cast<long>(i));
		else
			++i;
	}
	if (members_.size() != before) lastActivity_ = nowMs;
	broadcastMembers(out);
	return out;
}
