// The C++ tests of the functions of the executable. They call the functions directly, not
// through JSON-RPC. The test stage runs this executable; the production executable does not
// contain it.
#include <exception>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>

#include "../base64.hpp"
#include "../refusal.hpp"
#include "../times.hpp"
#include "unit_tests.hpp"

static int failures = 0;
static std::string_view current_test;

static void report(const std::string &message) {
    if (!current_test.empty()) {
        std::cerr << current_test << ": ";
    }
    std::cerr << message << "\n";
}

void report_check_failure(const std::string &message, const std::source_location &location) {
    report(std::string(location.file_name()) + ":" + std::to_string(location.line()) + ": " +
           message);
    failures = failures + 1;
}

void check(bool condition, const char *expression, const std::source_location &location) {
    if (!condition) {
        report_check_failure(std::string("check failed: ") + expression, location);
    }
}

void run_test(std::string_view name, const std::function<void()> &body) {
    const std::string_view previous_test = current_test;
    current_test = name;
    try {
        body();
    } catch (const Refusal &refusal) {
        report("uncaught refusal " +
               std::to_string(static_cast<int32_t>(error_code(refusal.reason))) + " " +
               std::string(refusal_detail_text(refusal.detail)));
        failures = failures + 1;
    } catch (const std::exception &error) {
        report(std::string("uncaught exception: ") + error.what());
        failures = failures + 1;
    } catch (...) {
        report("uncaught exception");
        failures = failures + 1;
    }
    current_test = previous_test;
}

int main() {
    try {
        run_test("base64 and time helpers", [] {
            CHECK(!decode_base64("").has_value());
            CHECK_EQ(decode_base64("Zm9v"), std::optional<std::string>("foo"));
            CHECK_EQ(decode_base64(" Zm9v\n"), std::optional<std::string>("foo"));
            CHECK(!decode_base64("!!==").has_value());
            CHECK_EQ(encode_base64("foo"), "Zm9v");
            CHECK_EQ(parse_utc_time("2030-01-01T00:00:00Z"), 1893456000);
            CHECK(!parse_utc_time("2030-01-01T00:00:00+00:00").has_value());
            CHECK_EQ(utc_seconds_text(1893456000), "2030-01-01T00:00:00Z");
        });
        run_signature_tests();
        run_content_tests();
        run_refusal_tests();
        run_watchdog_tests();
        run_rpc_tests();
        run_descriptor_json_tests();
        run_descriptor_xml_tests();
        run_worst_tests();

        if (failures != 0) {
            std::cerr << failures << " checks failed\n";
            return 1;
        }
        std::cout << "unit tests: OK\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "unit tests: " << error.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "unit tests: an error of a type that is not known\n";
        return 1;
    }
}
