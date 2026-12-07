// The methods that only the test executable has. This directory has two definitions of the
// function: test_methods.cpp with the methods, and no_test_methods.cpp with none, for the
// real executable.
#pragma once

#include <optional>
#include <string>

// Calls the test method `name` with the parameters of the request line `line`, and gives
// the response line for the request ID `id` (JSON text). Nothing if `name` is not a test
// method.
std::optional<std::string> call_test_method(const std::string &name, const std::string &line,
                                            const std::string &id);
