// The refusals, the members of an object and the values of the parameters (params.hpp).
#include "params.hpp"

#include <algorithm>
#include <utility>

#include "../limits.hpp"

namespace json {

// ---- The refusals ----

Refusal invalid_params(ErrorDetail detail, std::string message) {
    return Refusal{
        .reason = ErrorReason::INVALID_PARAMS,
        .detail = detail,
        .message = std::move(message),
    };
}

Refusal unknown_parameter() {
    return invalid_params(ErrorDetail::UNKNOWN_PARAMETER,
                          "the method does not have this parameter");
}

Refusal missing_parameter(std::string_view name) {
    return invalid_params(ErrorDetail::MISSING_PARAMETER,
                          "a necessary parameter is missing: " + std::string(name));
}

Refusal wrong_type(std::string_view kind, std::string_view name) {
    return invalid_params(ErrorDetail::WRONG_TYPE,
                          "the parameter must be " + std::string(kind) + ": " + std::string(name));
}

Refusal wrong_length(std::string_view name) {
    return invalid_params(ErrorDetail::OUT_OF_RANGE,
                          "the length of the parameter is not permitted: " + std::string(name));
}

Refusal wrong_number(std::string_view name) {
    return invalid_params(ErrorDetail::OUT_OF_RANGE,
                          "the parameter is out of range: " + std::string(name));
}

Refusal too_many_items(std::string_view name) {
    return invalid_params(ErrorDetail::OUT_OF_RANGE,
                          "the parameter has too many items: " + std::string(name));
}

// ---- The members of an object ----

Params read_params(const std::string &line) {
    Params params = {.doc = read_document(line)};
    if (params.doc == nullptr) {
        // json::read_request refuses such a line before.
        throw wrong_type("of a different type", "params");
    }
    // nullptr if the root is not an object, or has no `params`.
    params.object = member_of(yyjson_doc_get_root(params.doc.get()), "params");
    return params;
}

bool Members::next() {
    yyjson_val *key = yyjson_obj_iter_next(&iterator);
    if (key == nullptr) {
        return false;
    }
    name = std::string_view(yyjson_get_str(key), yyjson_get_len(key));
    value = yyjson_obj_iter_get_val(key);
    return true;
}

bool Members::take(std::string_view known) {
    if (name != known || std::ranges::contains(taken, known)) {
        return false;
    }
    taken.push_back(known);
    return true;
}

void Members::expect(std::string_view necessary) const {
    if (!std::ranges::contains(taken, necessary)) {
        throw missing_parameter(necessary);
    }
}

Members expect_members(yyjson_val *value, std::string_view name) {
    if (!yyjson_is_obj(value)) {
        throw wrong_type("an object", name);
    }
    return Members{.iterator = yyjson_obj_iter_with(value)};
}

Members members_of_params(const Params &params) {
    if (params.object == nullptr) {
        // The iterator of nullptr has no members.
        return Members{.iterator = yyjson_obj_iter_with(nullptr)};
    }
    return expect_members(params.object, "params");
}

// ---- The values ----

std::string expect_any_text(yyjson_val *value, std::string_view name) {
    if (!yyjson_is_str(value)) {
        throw wrong_type("text", name);
    }
    return std::string(yyjson_get_str(value), yyjson_get_len(value));
}

std::string expect_text(yyjson_val *value, std::string_view name, size_t max_bytes) {
    std::string text = expect_any_text(value, name);
    if (text.empty() || text.size() > max_bytes) {
        throw wrong_length(name);
    }
    return text;
}

std::string expect_word(yyjson_val *value, std::string_view name) {
    return expect_text(value, name, 16);
}

bool expect_bool(yyjson_val *value, std::string_view name) {
    if (!yyjson_is_bool(value)) {
        throw wrong_type("true or false", name);
    }
    return yyjson_get_bool(value);
}

int64_t expect_integer(yyjson_val *value, std::string_view name, int64_t minimum, int64_t maximum) {
    if (!yyjson_is_int(value)) {
        throw wrong_type("an integer", name);
    }
    // A number that is too large for int64_t is an unsigned integer in yyjson.
    if (yyjson_is_uint(value) && yyjson_get_uint(value) > static_cast<uint64_t>(maximum)) {
        throw wrong_number(name);
    }
    int64_t number = yyjson_get_sint(value);
    if (number < minimum || number > maximum) {
        throw wrong_number(name);
    }
    return number;
}

std::vector<yyjson_val *> expect_items(yyjson_val *value, std::string_view name) {
    if (!yyjson_is_arr(value)) {
        throw wrong_type("a list", name);
    }
    std::vector<yyjson_val *> items = items_of(value);
    if (items.size() > MAX_PARAM_ITEMS) {
        throw too_many_items(name);
    }
    return items;
}

std::vector<std::string> expect_texts(yyjson_val *value, std::string_view name, size_t max_bytes) {
    std::vector<std::string> texts;
    for (yyjson_val *item : expect_items(value, name)) {
        texts.push_back(expect_text(item, name, max_bytes));
    }
    return texts;
}

} // namespace json
