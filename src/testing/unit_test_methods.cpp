// The C++ unit tests need one fault path of the request loop. This object is linked only
// into build/saml-glovebox-unit-test, not into the production executable.
#include "test_methods.hpp"

#include <optional>
#include <stdexcept>
#include <string>

#include "../json/yy.hpp"
#include "../limits.hpp"

// The response line with the text `text` as the result.
static std::string text_response(const std::string &id, const std::string &text) {
    json::MutDoc document = json::new_document();
    return json::result_response(document.get(), id, json::text_value(document.get(), text));
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
std::optional<std::string> call_test_method(const std::string &name, const std::string &line,
                                            const std::string &id) {
    (void)line;
    if (name == "unit.throw") {
        throw std::runtime_error("a test exception");
    }
    if (name == "unit.response_at_limit") {
        const std::string empty = text_response(id, "");
        const std::string result(MAX_RESPONSE_BYTES - empty.size(), 'x');
        return text_response(id, result);
    }
    if (name == "unit.response_over_limit") {
        const std::string empty = text_response(id, "");
        const std::string result(MAX_RESPONSE_BYTES - empty.size() + 1, 'x');
        return text_response(id, result);
    }
    return std::nullopt;
}
