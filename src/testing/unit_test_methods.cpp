// The C++ unit tests need one fault path of the request loop. This object is linked only
// into build/saml-glovebox-unit-test, not into the production or -test executable.
#include "test_methods.hpp"

#include <optional>
#include <stdexcept>
#include <string>

#include "../json/response.hpp"
#include "../limits.hpp"

std::optional<std::string> call_test_method(const std::string &name, const std::string &line,
                                            const std::string &id) {
    (void)line;
    if (name == "unit.throw") {
        throw std::runtime_error("a test exception");
    }
    if (name == "unit.response_at_limit") {
        const std::string empty = json::write_result_response(id, std::string());
        const std::string result(MAX_RESPONSE_BYTES - empty.size(), 'x');
        return json::write_result_response(id, result);
    }
    if (name == "unit.response_over_limit") {
        const std::string empty = json::write_result_response(id, std::string());
        const std::string result(MAX_RESPONSE_BYTES - empty.size() + 1, 'x');
        return json::write_result_response(id, result);
    }
    return std::nullopt;
}

bool test_clock_permitted() {
    return false;
}
