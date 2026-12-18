// The production executable has no test methods.
#include "test_methods.hpp"

std::optional<std::string> call_test_method(const std::string & /*name*/,
                                            const std::string & /*line*/,
                                            const std::string & /*id*/) {
    return std::nullopt;
}
