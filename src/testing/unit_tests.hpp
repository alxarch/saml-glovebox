// The checks of the C++ unit tests.
#pragma once

#include <functional>
#include <string_view>
#include <vector>

// The rule IDs that a test proves. The second argument of run_test is the C++ form of
// the @rule decorators of the Python profile tests: it is written on the line of the test
// and the runner can report the union for a coverage check.
using RuleIds = std::vector<std::string_view>;

void check(bool condition, const char *expression, int line);
void run_test(std::string_view name, const RuleIds &rules, const std::function<void()> &body);
void run_signature_tests();
void run_content_tests();
void run_watchdog_tests();
void run_rpc_tests();
void run_descriptor_tests();
void run_worst_tests();
const std::vector<std::string_view> &tested_rules();

#define CHECK(expression) check((expression), #expression, __LINE__)
