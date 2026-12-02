#include "stun_client.hpp"

#include "colors.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ostream>

namespace {

using Clock = std::chrono::steady_clock;

struct Pending {
	uint8_t              txId[12];
	std::vector<uint8_t> wire;
	Clock::time_point    firstSend{};
	Clock::time_point    nextSend{};
	int                  intervalMs = 0;
	int                  sends      = 0;
};

const char* flagText(uint32_t f) {
	if ((f & CHANGE_IP) && (f & CHANGE_PORT)) return " [change IP+port]";
	if (f & CHANGE_IP)                        return " [change IP]";
	if (f & CHANGE_PORT)                      return " [change port]";
	return "";
}

int msBetween(Clock::time_point a, Clock::time_point b) {
	return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count());
}

} // namespace

void runTransactions(UdpSocket& sock, std::vector<StunTransaction>& txs,
		const StunTiming& timing, std::ostream* log) {
	if (txs.empty()) return;

	const auto start    = Clock::now();
	const auto deadline = start + std::chrono::milliseconds(timing.timeoutMs);

	std::vector<Pending> pend(txs.size());
	for (size_t i = 0; i < txs.size(); ++i) {
		txs[i].answered = false;
		makeTxId(pend[i].txId);
		StunMessage msg(STUN_BINDING_REQUEST, pend[i].txId);
		if (txs[i].changeFlags) msg.addChangeRequest(txs[i].changeFlags);
		msg.addFingerprint();
		pend[i].wire       = std::move(msg.data);
		pend[i].nextSend   = start;
		pend[i].intervalMs = timing.rtoMs;
	}

	uint8_t buf[2048];
	for (;;) {
		auto now = Clock::now();
		bool anyOpen = false;
		auto wake = deadline;

		for (size_t i = 0; i < txs.size(); ++i) {
			if (txs[i].answered) continue;
			anyOpen = true;
			Pending& p = pend[i];
			if (now >= p.nextSend && now < deadline) {
				if (p.sends == 0) p.firstSend = now;
				bool ok = sock.sendTo(p.wire, txs[i].server);
				++p.sends;
				if (log)
					*log << CLR_BLUE "  → " << txs[i].label << " " << txs[i].server.str()
						<< flagText(txs[i].changeFlags)
						<< (p.sends > 1 ? " (retransmit " + std::to_string(p.sends - 1) + ")" : "")
						<< (ok ? "" : CLR_RED " send failed")
						<< CLR_RESET "\n";
				p.nextSend   = now + std::chrono::milliseconds(p.intervalMs);
				p.intervalMs = std::min(p.intervalMs * 2, 1000);
			}
			wake = std::min(wake, p.nextSend);
		}
		if (!anyOpen || now >= deadline) break;

		StunAddress from;
		ssize_t n = sock.recvFrom(buf, sizeof(buf), std::max(0, msBetween(now, wake)), from);
		if (n <= 0) continue;

		for (size_t i = 0; i < txs.size(); ++i) {
			if (txs[i].answered || pend[i].sends == 0) continue;
			StunResponse r = parseResponse(buf, n, pend[i].txId);
			if (!r.received) continue;
			r.senderAddr      = from;
			txs[i].resp       = r;
			txs[i].answered   = true;
			txs[i].rttMs      = msBetween(pend[i].firstSend, Clock::now());
			if (log) {
				*log << CLR_GREEN "  ✓ " CLR_RESET << txs[i].label
					<< " mapped=" << r.mappedAddress.str()
					<< " from=" << from.str();
				if (r.otherAddress.valid)   *log << " other=" << r.otherAddress.str();
				if (r.changedAddress.valid) *log << " changed=" << r.changedAddress.str();
				if (!r.software.empty())    *log << CLR_YELLOW " [" << r.software << "]" CLR_RESET;
				if (r.fingerprintOk)        *log << CLR_GREEN " [FP✓]" CLR_RESET;
				*log << " " << txs[i].rttMs << "ms\n";
			}
			break;
		}
	}

	if (log)
		for (const auto& t : txs)
			if (!t.answered)
				*log << CLR_YELLOW "  ✗ " << t.label << " " << t.server.str()
					<< flagText(t.changeFlags) << " — no reply\n" CLR_RESET;
}

StunTransaction runTransaction(UdpSocket& sock, const std::string& label,
		const StunAddress& server, uint32_t changeFlags,
		const StunTiming& timing, std::ostream* log) {
	std::vector<StunTransaction> v(1);
	v[0].label       = label;
	v[0].server      = server;
	v[0].changeFlags = changeFlags;
	runTransactions(sock, v, timing, log);
	return v[0];
}
