#include "test.hpp"

#include "term.hpp"

TEST(hide_ip_masks_addresses) {
	CHECK_EQ(maskIps("Public IP  : 203.0.113.45:38988\n"), std::string("Public IP  : ***.*.***.**:38988\n"));
	CHECK_EQ(maskIps("mapped=198.51.100.7:1 from=[2001:db8::1]:3478"),
	         std::string("mapped=***.**.***.*:1 from=[****:***::*]:3478"));
	CHECK_EQ(maskIps("\"ip\": \"fe80::1\","), std::string("\"ip\": \"****::*\","));
	CHECK_EQ(maskIps("\033[36m10.0.0.5\033[0m"), std::string("\033[36m**.*.*.*\033[0m"));
	CHECK_EQ(maskIps("(192.168.1.20)"), std::string("(***.***.*.**)"));
	// Lengths are kept, so tables stay aligned.
	std::string row = "  ✓ stun.example.com:3478  mapped=203.0.113.45:5000   10ms";
	CHECK_EQ(maskIps(row).size(), row.size());

	// Not addresses: versions, times, RTTs, codes, words, out-of-range numbers.
	for (const char* keep : {"v1.1.0-18-g29e6295", "14:03", "12:34:56", "61.8 ms",
	                         "NC1-0420C-QP0VS-1CP03", "room K7Q-4M2", "1.2.3", "300.1.1.1",
	                         "deadbeef", "stun.l.google.com:19302", "x1.2.3.4", "1.2.3.4x"})
		CHECK_EQ(maskIps(keep), std::string(keep));
}
