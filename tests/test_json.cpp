#include "test.hpp"

#include "address.hpp"
#include "json.hpp"

#include <sstream>

TEST(json_escape) {
	CHECK_EQ(jsonEscape("plain"), std::string("plain"));
	CHECK_EQ(jsonEscape("a\"b\\c"), std::string("a\\\"b\\\\c"));
	CHECK_EQ(jsonEscape("x\ny\tz"), std::string("x\\ny\\tz"));
	CHECK_EQ(jsonEscape(std::string("\x01", 1)), std::string("\\u0001"));
	CHECK_EQ(jsonEscape("héllo"), std::string("héllo")); // UTF-8 passes through
}

TEST(json_writer_structure) {
	std::ostringstream os;
	JsonWriter j(os);
	j.beginObject()
		.key("n").value(3)
		.key("s").value("x")
		.key("b").value(false)
		.key("d").value(1.5, 2)
		.key("none").null()
		.key("addr").value(StunAddress("192.0.2.1", 80))
		.key("bad").value(StunAddress())
		.key("arr").beginArray().value(1).value(2).endArray()
		.key("empty").beginArray().endArray()
		.endObject();
	const std::string expect =
		"{\n"
		"  \"n\": 3,\n"
		"  \"s\": \"x\",\n"
		"  \"b\": false,\n"
		"  \"d\": 1.50,\n"
		"  \"none\": null,\n"
		"  \"addr\": {\n"
		"    \"ip\": \"192.0.2.1\",\n"
		"    \"port\": 80\n"
		"  },\n"
		"  \"bad\": null,\n"
		"  \"arr\": [\n"
		"    1,\n"
		"    2\n"
		"  ],\n"
		"  \"empty\": []\n"
		"}\n";
	CHECK_EQ(os.str(), expect);
}
