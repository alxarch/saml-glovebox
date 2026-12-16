// The production executable has no test methods.
#include "test_methods.hpp"

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
std::optional<std::string> call_test_method(const std::string &name, const std::string &line,
                                            const std::string &id) {
    (void)name;
    (void)line;
    (void)id;
    return std::nullopt;
}
