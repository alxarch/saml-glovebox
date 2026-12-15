// The C++ unit tests need one fault path of the request loop. This object is linked only
// into build/saml-glovebox-unit-test, not into the production or -test executable.
#include "test_methods.hpp"

#include <optional>
#include <stdexcept>
#include <string>

std::optional<std::string> call_test_method(const std::string &name, const std::string &line,
                                            const std::string &id) {
    (void)line;
    (void)id;
    if (name == "unit.throw") {
        throw std::runtime_error("a test exception");
    }
    return std::nullopt;
}

bool test_clock_permitted() {
    return false;
}
