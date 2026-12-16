// The checks of the C++ unit tests.
#pragma once

#include <functional>
#include <optional>
#include <source_location>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

void check(bool condition, const char *expression, const std::source_location &location);
void report_check_failure(const std::string &message, const std::source_location &location);

template <typename T> std::string value_text(const T &value) {
    if constexpr (std::is_enum_v<T>) {
        return std::to_string(static_cast<std::underlying_type_t<T>>(value));
    } else {
        std::ostringstream text;
        text << value;
        return text.str();
    }
}

template <typename T> std::string value_text(const std::optional<T> &value) {
    if (!value.has_value()) {
        return "nullopt";
    }
    return value_text(value.value());
}

template <typename T> std::string value_text(const std::vector<T> &value) {
    std::ostringstream text;
    text << "[";
    for (size_t index = 0; index < value.size(); index++) {
        if (index != 0) {
            text << ", ";
        }
        text << value_text(value[index]);
    }
    text << "]";
    return text.str();
}

// Compares two values without a signed/unsigned mismatch warning. For integers, -1 and a
// large unsigned value are different, as they are in the arithmetic of the values.
template <typename Actual, typename Expected>
bool values_equal(const Actual &actual, const Expected &expected) {
    if constexpr (std::is_integral_v<Actual> && std::is_integral_v<Expected>) {
        return std::cmp_equal(actual, expected);
    } else {
        return actual == expected;
    }
}

template <typename Actual, typename Expected>
void check_equal(const Actual &actual, const Expected &expected, const char *actual_expression,
                 const char *expected_expression, const std::source_location &location) {
    if (values_equal(actual, expected)) {
        return;
    }
    report_check_failure(std::string("check failed: ") + actual_expression +
                             " == " + expected_expression + " (actual: " + value_text(actual) +
                             ", expected: " + value_text(expected) + ")",
                         location);
}
void run_test(std::string_view name, const std::function<void()> &body);
void run_signature_tests();
void run_content_tests();
void run_refusal_tests();
void run_watchdog_tests();
void run_rpc_tests();
void run_descriptor_json_tests();
void run_descriptor_xml_tests();
void run_worst_tests();

#define CHECK(expression) check((expression), #expression, std::source_location::current())
#define CHECK_EQ(actual, expected)                                                                 \
    check_equal((actual), (expected), #actual, #expected, std::source_location::current())
