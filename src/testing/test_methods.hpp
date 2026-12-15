// The private dispatch hook of the unit-test binary. The production executable has no
// methods: no_test_methods.cpp returns nothing. unit_test_methods.cpp adds only the faults
// that the C++ tests of the request loop need.
#pragma once

#include <optional>
#include <string>

// Calls the private test hook `name` with the parameters of the request line `line`, and
// gives the response line for the request ID `id` (JSON text). Nothing if `name` is not a
// hook of this build.
std::optional<std::string> call_test_method(const std::string &name, const std::string &line,
                                            const std::string &id);
