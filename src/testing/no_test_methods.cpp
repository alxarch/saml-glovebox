// The real executable has no test methods.
#include "test_methods.hpp"

std::optional<std::string> call_test_method(const std::string &name, const std::string &line,
                                            const std::string &id) {
    (void)name;
    (void)line;
    (void)id;
    return std::nullopt;
}

bool test_clock_permitted() {
    return false;
}
