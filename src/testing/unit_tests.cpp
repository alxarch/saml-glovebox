// The C++ tests of the functions of the executable. They call the functions directly, not
// through JSON-RPC. The test stage runs this executable; the production executable does not
// contain it.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#include <optional>
#include <string>

#include "../base64.hpp"
#include "../refusal.hpp"
#include "../times.hpp"

TEST_CASE("base64 and time helpers") {
    CHECK(!decode_base64("").has_value());
    CHECK_EQ(decode_base64("Zm9v"), std::optional<std::string>("foo"));
    CHECK_EQ(decode_base64(" Zm9v\n"), std::optional<std::string>("foo"));
    CHECK(!decode_base64("!!==").has_value());
    CHECK_EQ(encode_base64("foo"), "Zm9v");
    CHECK_EQ(parse_utc_time("2030-01-01T00:00:00Z"), 1893456000);
    CHECK(!parse_utc_time("2030-01-01T00:00:00+00:00").has_value());
    CHECK_EQ(utc_seconds_text(1893456000), "2030-01-01T00:00:00Z");
    CHECK(!is_later_than(1893456000, 1893456000));
    CHECK(is_later_than(1893456001, 1893456000));
    CHECK(!is_later_than(1893455999, 1893456000));
}
