#include "group_proto.hpp"

#include "bytes.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace {

constexpr uint8_t kMagic[4]   = {'N', 'C', 'P', 'T'};
constexpr uint8_t kMsgVersion = 1;

constexpr uint8_t kLinkIn       = 0x01;
constexpr uint8_t kLinkOut      = 0x02;
constexpr uint8_t kLinkMeasured = 0x04;

void putMember(std::vector<uint8_t>& b, const GroupMember& m) {
	std::string name = sanitizeName(m.name);
	put8(b, static_cast<uint8_t>(name.size()));
	b.insert(b.end(), name.begin(), name.end());
	std::vector<uint8_t> info = packPeerInfo(m.info);
	put8(b, static_cast<uint8_t>(info.size()));
	b.insert(b.end(), info.begin(), info.end());
}

bool getMember(Reader& r, GroupMember& m) {
	size_t nlen = r.u8();
	if (nlen > kMaxNameLen) return false;
	m.name = sanitizeName(r.str(nlen));
	size_t ilen = r.u8();
	if (!r.need(ilen)) return false;
	std::string err;
	bool ok = unpackPeerInfo(r.p, ilen, m.info, err);
	r.p += ilen;
	r.left -= ilen;
	return ok && r.ok;
}

void putStats(std::vector<uint8_t>& b, const PeerStats& s) {
	put32(b, s.pingsSent);
	put32(b, s.pongsReceived);
	put32(b, s.pingsReceived);
	put32(b, s.rttMinUs);
	put32(b, s.rttAvgUs);
	put32(b, s.rttMaxUs);
	put32(b, s.jitterUs);
}

PeerStats getStats(Reader& r) {
	PeerStats s;
	s.pingsSent     = r.u32();
	s.pongsReceived = r.u32();
	s.pingsReceived = r.u32();
	s.rttMinUs      = r.u32();
	s.rttAvgUs      = r.u32();
	s.rttMaxUs      = r.u32();
	s.jitterUs      = r.u32();
	return s;
}

const char kB32[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

int b32val(char c) {
	c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
	if (c == 'O') c = '0';
	if (c == 'I' || c == 'L') c = '1';
	const char* p = std::strchr(kB32, c);
	return (p && c) ? static_cast<int>(p - kB32) : -1;
}

} // namespace

const char* rejectText(RejectReason r) {
	switch (r) {
		case RejectReason::NoRoom:  return "no such room — check the room code (a room closes when everyone has left)";
		case RejectReason::Full:    return "the group is full (at most 8 members)";
		case RejectReason::Started: return "the group test has already started";
		case RejectReason::Family:  return "the group uses the other IP version (-4 / -6)";
		case RejectReason::Busy:    return "the server has too many rooms open — try again later";
	}
	return "rejected";
}

const char* pathKindId(PathKind k) {
	switch (k) {
		case PathKind::Public:    return "public";
		case PathKind::Lan:       return "lan";
		case PathKind::Predicted: return "predicted";
		case PathKind::Reflexive: return "peer-reflexive";
		case PathKind::None:      break;
	}
	return "";
}

PathKind pathKindFromId(const std::string& id) {
	if (id == "public")         return PathKind::Public;
	if (id == "lan")            return PathKind::Lan;
	if (id == "predicted")      return PathKind::Predicted;
	if (id == "peer-reflexive") return PathKind::Reflexive;
	return PathKind::None;
}

const LinkReport* MemberReport::find(uint32_t peer) const {
	for (const auto& l : links)
		if (l.peer == peer) return &l;
	return nullptr;
}

std::string sanitizeName(const std::string& s) {
	std::string out;
	for (char c : s) {
		if (out.size() >= kMaxNameLen) break;
		if (c >= 0x21 && c <= 0x7e) out += c;
		else if (c == ' ' && !out.empty()) out += '_';
	}
	return out;
}

std::string sanitizeText(const std::string& s) {
	std::string out;
	const auto* p = reinterpret_cast<const unsigned char*>(s.data());
	const size_t n = s.size();
	for (size_t i = 0; i < n;) {
		unsigned char c = p[i];
		size_t len = 0;
		uint32_t cp = 0;
		if (c < 0x80)                { len = 1; cp = c; }
		else if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1F; }
		else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0F; }
		else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07; }
		bool ok = len > 0 && i + len <= n;
		for (size_t k = 1; ok && k < len; ++k) {
			if ((p[i + k] & 0xC0) != 0x80) ok = false;
			else cp = (cp << 6) | (p[i + k] & 0x3F);
		}
		// Reject overlong forms, surrogates and out-of-range code points.
		static const uint32_t kMin[5] = {0, 0, 0x80, 0x800, 0x10000};
		if (ok && (cp < kMin[len] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))) ok = false;
		if (!ok) { ++i; continue; }
		if (cp == '\t') cp = ' ';
		bool control = cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F);
		if (!control) {
			if (out.size() + len > kMaxChatText) break;
			if (cp == ' ') out += ' ';
			else out.append(s, i, len);
		}
		i += len;
	}
	return out;
}

// ── Messages ───────────────────────────────────────────────────────────────

std::vector<uint8_t> encodeGroupMsg(const GroupMsg& m) {
	std::vector<uint8_t> b(kMagic, kMagic + 4);
	put8(b, kMsgVersion);
	put8(b, static_cast<uint8_t>(m.type));
	put8(b, m.flags);
	put8(b, 0);
	put32(b, m.from);
	put32(b, m.to);
	put32(b, m.room);
	switch (m.type) {
		case GroupType::Hello:
			putMember(b, m.self);
			break;
		case GroupType::Welcome:
		case GroupType::Start:
			break;
		case GroupType::Members: {
			size_t n = std::min(m.members.size(), kMaxGroup);
			put8(b, m.started ? 1 : 0);
			put8(b, static_cast<uint8_t>(n));
			for (size_t i = 0; i < n; ++i) putMember(b, m.members[i]);
			break;
		}
		case GroupType::Report: {
			size_t n = std::min(m.report.links.size(), kMaxGroup - 1);
			put8(b, m.have);
			put32(b, m.report.member);
			put8(b, static_cast<uint8_t>(n));
			for (size_t i = 0; i < n; ++i) {
				const LinkReport& l = m.report.links[i];
				put32(b, l.peer);
				put8(b, static_cast<uint8_t>((l.inbound ? kLinkIn : 0) |
					(l.outbound ? kLinkOut : 0) | (l.measured ? kLinkMeasured : 0)));
				put8(b, static_cast<uint8_t>(l.path));
				put32(b, static_cast<uint32_t>(l.connectMs));
				putStats(b, l.stats);
				put32(b, l.pingsExpected);
			}
			break;
		}
		case GroupType::Reject:
			put8(b, static_cast<uint8_t>(m.reason));
			break;
		case GroupType::Chat: {
			std::string t = sanitizeText(m.text);
			put32(b, m.chatId);
			put16(b, static_cast<uint16_t>(t.size()));
			b.insert(b.end(), t.begin(), t.end());
			break;
		}
		case GroupType::ChatAck:
			put32(b, m.chatId);
			break;
		case GroupType::Bye:
			break;
		case GroupType::Relay:
			put32(b, m.relayTarget);
			put16(b, static_cast<uint16_t>(m.relayData.size()));
			b.insert(b.end(), m.relayData.begin(), m.relayData.end());
			break;
	}
	return b;
}

bool decodeGroupMsg(const uint8_t* buf, size_t len, GroupMsg& out) {
	if (len < 20 || std::memcmp(buf, kMagic, 4) != 0 || buf[4] != kMsgVersion) return false;
	Reader r{buf + 5, len - 5};
	GroupMsg m;
	uint8_t type = r.u8();
	m.flags = r.u8();
	r.u8();
	m.from = r.u32();
	m.to   = r.u32();
	m.room = r.u32();
	switch (type) {
		case 5:
			m.type = GroupType::Hello;
			if (!getMember(r, m.self)) return false;
			break;
		case 6:
			m.type = GroupType::Welcome;
			break;
		case 7: {
			m.type    = GroupType::Members;
			m.started = r.u8() != 0;
			size_t n  = r.u8();
			if (n > kMaxGroup) return false;
			for (size_t i = 0; i < n; ++i) {
				GroupMember gm;
				if (!getMember(r, gm)) return false;
				m.members.push_back(gm);
			}
			break;
		}
		case 8:
			m.type = GroupType::Start;
			break;
		case 9: {
			m.type          = GroupType::Report;
			m.have          = r.u8();
			m.report.member = r.u32();
			size_t n        = r.u8();
			if (n >= kMaxGroup) return false;
			for (size_t i = 0; i < n; ++i) {
				LinkReport l;
				l.peer     = r.u32();
				uint8_t f  = r.u8();
				l.inbound  = f & kLinkIn;
				l.outbound = f & kLinkOut;
				l.measured = f & kLinkMeasured;
				uint8_t p  = r.u8();
				l.path     = p <= static_cast<uint8_t>(PathKind::Reflexive)
				             ? static_cast<PathKind>(p) : PathKind::None;
				l.connectMs = static_cast<int>(r.u32());
				if (l.connectMs < -1) l.connectMs = -1;
				l.stats    = getStats(r);
				l.pingsExpected = r.u32();
				m.report.links.push_back(l);
			}
			break;
		}
		case 10: {
			m.type = GroupType::Reject;
			uint8_t why = r.u8();
			m.reason = (why >= 1 && why <= 5) ? static_cast<RejectReason>(why) : RejectReason::NoRoom;
			break;
		}
		case 11: {
			m.type   = GroupType::Chat;
			m.chatId = r.u32();
			size_t n = r.u16();
			if (n > kMaxChatText) return false;
			m.text = sanitizeText(r.str(n));
			break;
		}
		case 12:
			m.type   = GroupType::ChatAck;
			m.chatId = r.u32();
			break;
		case 13:
			m.type = GroupType::Bye;
			break;
		case 14: {
			m.type        = GroupType::Relay;
			m.relayTarget = r.u32();
			size_t n      = r.u16();
			if (n > 1024 || !r.need(n)) return false;
			m.relayData.assign(r.p, r.p + n);
			r.p += n;
			r.left -= n;
			break;
		}
		default:
			return false;
	}
	if (!r.ok) return false;
	out = m;
	return true;
}

// ── Room codes ─────────────────────────────────────────────────────────────

std::string encodeRoomCode(uint32_t room) {
	std::string s;
	for (int i = 5; i >= 0; --i) s += kB32[(room >> (5 * i)) & 31];
	return s.substr(0, 3) + "-" + s.substr(3);
}

bool decodeRoomCode(const std::string& text, uint32_t& room) {
	uint32_t v = 0;
	int n = 0;
	for (char c : text) {
		if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
		int d = b32val(c);
		if (d < 0 || ++n > 6) return false;
		v = (v << 5) | static_cast<uint32_t>(d);
	}
	if (n != 6 || v == 0) return false;
	room = v;
	return true;
}

// ── Results ────────────────────────────────────────────────────────────────

int lossPct(uint32_t sent, uint32_t got) {
	if (sent == 0) return 0;
	got = std::min(got, sent);
	return static_cast<int>((100.0 * (sent - got)) / sent + 0.5);
}

std::vector<PairResult> analyzePairs(const std::vector<GroupMember>& members,
		const std::map<uint32_t, MemberReport>& reports) {
	auto linkOf = [&](size_t from, size_t to) -> const LinkReport* {
		auto it = reports.find(members[from].info.token);
		return it == reports.end() ? nullptr : it->second.find(members[to].info.token);
	};

	std::vector<PairResult> out;
	const size_t n = members.size();
	for (size_t a = 0; a < n; ++a) {
		for (size_t b = a + 1; b < n; ++b) {
			PairResult p;
			p.a = a;
			p.b = b;
			p.prediction = predictP2P(members[a].info, members[b].info);
			const LinkReport* ab = linkOf(a, b); // a's view of b
			const LinkReport* ba = linkOf(b, a); // b's view of a
			p.missingReport = !reports.count(members[a].info.token) ||
			                  !reports.count(members[b].info.token);
			p.aToB = (ab && ab->outbound) || (ba && ba->inbound);
			p.bToA = (ba && ba->outbound) || (ab && ab->inbound);
			p.path = ab && ab->path != PathKind::None ? ab->path
			       : ba ? ba->path : PathKind::None;

			if (ab && ab->measured && ab->stats.pongsReceived) {
				p.rttAbUs  = ab->stats.rttAvgUs;
				p.jitterUs = ab->stats.jitterUs;
			}
			if (ba && ba->measured && ba->stats.pongsReceived) {
				p.rttBaUs = ba->stats.rttAvgUs;
				if (p.jitterUs < 0) p.jitterUs = ba->stats.jitterUs;
			}
			// One-way loss is seen by the receiving side.
			if (ba && ba->pingsExpected)
				p.lossAbPct = lossPct(ba->pingsExpected, ba->stats.pingsReceived);
			if (ab && ab->pingsExpected)
				p.lossBaPct = lossPct(ab->pingsExpected, ab->stats.pingsReceived);
			p.measured = p.rttAbUs >= 0 || p.rttBaUs >= 0 || p.lossAbPct >= 0 || p.lossBaPct >= 0;
			out.push_back(p);
		}
	}

	// Pairs without a direct path: the member both of them reach directly,
	// with the lowest round trip over both links, carries their chat.
	auto cost = [&](size_t x, size_t y) -> int64_t { // -1: no direct path
		if (x > y) std::swap(x, y);
		for (const auto& p : out) {
			if (p.a != x || p.b != y) continue;
			if (!p.connected()) return -1;
			int64_t r = p.rttAbUs >= 0 && p.rttBaUs >= 0 ? (p.rttAbUs + p.rttBaUs) / 2
			          : p.rttAbUs >= 0 ? p.rttAbUs : p.rttBaUs;
			return r >= 0 ? r : kUnmeasuredRttUs;
		}
		return -1;
	};
	for (auto& p : out) {
		if (p.connected()) continue;
		int64_t best = -1;
		for (size_t m = 0; m < n; ++m) {
			if (m == p.a || m == p.b) continue;
			int64_t c1 = cost(p.a, m), c2 = cost(m, p.b);
			if (c1 < 0 || c2 < 0) continue;
			if (best < 0 || c1 + c2 < best) { best = c1 + c2; p.via = static_cast<int>(m); }
		}
	}
	return out;
}
