// The methods that only the test executable has. This directory has two definitions of the
// function: test_methods.cpp with the methods, and no_test_methods.cpp with none, for the
// real executable.
#pragma once

#include <string>

#include <yyjson.h>

// Calls the test method `name`. Returns nullptr if `name` is not a test method.
yyjson_mut_val *call_test_method(const std::string &name, yyjson_val *params,
                                 yyjson_mut_doc *response);
