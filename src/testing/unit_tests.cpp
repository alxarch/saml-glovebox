// The C++ tests of the functions of the executable. They call the functions directly, not
// through JSON-RPC. The test stage runs this executable; the production executable does not
// contain it.
#include <algorithm>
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
static RuleIds current_rules;
static std::vector<std::string_view> all_rules;
static bool list_rules_mode = false;

static void report(const std::string &message) {
    if (!current_test.empty()) {
        std::cerr << current_test << ": ";
    }
    std::cerr << message;
    for (std::string_view rule : current_rules) {
        std::cerr << " [" << rule << "]";
    }
    std::cerr << "\n";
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

bool listing_rules() {
    return list_rules_mode;
}

void run_test(std::string_view name, const RuleIds &rules, const std::function<void()> &body) {
    for (std::string_view rule : rules) {
        if (std::find(all_rules.begin(), all_rules.end(), rule) == all_rules.end()) {
            all_rules.push_back(rule);
        }
    }
    if (list_rules_mode) {
        return;
    }
    const std::string_view previous_test = current_test;
    const RuleIds previous_rules = current_rules;
    current_test = name;
    current_rules = rules;
    try {
        body();
    } catch (const Refusal &refusal) {
        report("uncaught refusal " + std::to_string(refusal.code) + " " + refusal.detail);
        failures = failures + 1;
    } catch (const std::exception &error) {
        report(std::string("uncaught exception: ") + error.what());
        failures = failures + 1;
    } catch (...) {
        report("uncaught exception");
        failures = failures + 1;
    }
    current_test = previous_test;
    current_rules = previous_rules;
}

void run_test(std::string_view name, const std::function<void()> &body) {
    run_test(name, body);
}

const std::vector<std::string_view> &tested_rules() {
    static std::vector<std::string_view> sorted = [] {
        std::vector<std::string_view> result = all_rules;
        std::sort(result.begin(), result.end());
        return result;
    }();
    return sorted;
}

int main(int argc, char **argv) {
    try {
        const bool list_rules = argc == 2 && std::string_view(argv[1]) == "--list-rules";
        list_rules_mode = list_rules;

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
        run_watchdog_tests();
        run_rpc_tests();
        run_descriptor_json_tests();
        run_descriptor_xml_tests();
        run_worst_tests();

        if (failures != 0) {
            std::cerr << failures << " checks failed\n";
            return 1;
        }
        if (list_rules) {
            for (std::string_view rule : tested_rules()) {
                std::cout << rule << "\n";
            }
        } else {
            std::cout << "unit tests: OK\n";
        }
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "unit tests: " << error.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "unit tests: an error of a type that is not known\n";
        return 1;
    }
}
