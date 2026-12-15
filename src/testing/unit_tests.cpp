// The C++ tests of the functions of the executable. They call the functions directly, not
// through JSON-RPC. The test stage runs this executable; the production executable and the
// test-method executable do not contain it.
#include <iostream>
#include <optional>
#include <string>

#include "../base64.hpp"
#include "../times.hpp"

namespace {
int failures = 0;

void check(bool condition, const char *expression, int line) {
    if (!condition) {
        std::cerr << "unit_tests.cpp:" << line << ": check failed: " << expression << "\n";
        failures = failures + 1;
    }
}
} // namespace

#define CHECK(expression) check((expression), #expression, __LINE__)

int main() {
    CHECK(!decode_base64("").has_value());
    CHECK(decode_base64("Zm9v") == std::optional<std::string>("foo"));
    CHECK(decode_base64(" Zm9v\n") == std::optional<std::string>("foo"));
    CHECK(!decode_base64("!!==").has_value());
    CHECK(encode_base64("foo") == "Zm9v");

    CHECK(parse_utc_time("2030-01-01T00:00:00Z") == 1893456000);
    CHECK(!parse_utc_time("2030-01-01T00:00:00+00:00").has_value());
    CHECK(utc_seconds_text(1893456000) == "2030-01-01T00:00:00Z");

    if (failures != 0) {
        std::cerr << failures << " checks failed\n";
        return 1;
    }
    std::cout << "unit tests: OK\n";
    return 0;
}
