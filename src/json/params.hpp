// The reading of the parameters of a method from the `params` object of a request line,
// for the files src/json/decode*.cpp only. No other directory includes this header.
//
// The refusal of each parameter is "invalid_params" with a detail word: a member that the
// object does not have, or has two times, is "unknown_parameter", a necessary member that
// is not there is "missing_parameter", a value of a different type is "wrong_type", and a
// text or a number out of its limits is "out_of_range". The message of a refusal ends with
// the name of the member. An item of a list has the name of the list.
//
// The order of the checks of an object. The first problem is the refusal, so the order is
// part of the interface:
// 1. The value must be an object.
// 2. Each member is read in the order of the JSON text. A member is refused at its place
//    if the object does not have its name, if its name was there before, or if its value
//    is not correct.
// 3. After the last member: each necessary member must be there, in the order of the
//    expect() calls.
// The function of each object has one loop of this form:
//
//     Members members = expect_members(value, name);
//     while (members.next()) {
//         if (members.take("format")) {
//             result.format = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
//         } else {
//             throw unknown_parameter();
//         }
//     }
//     members.expect("value");
//
// A check that needs more than one value is made after the read of all the parameters.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../refusal.hpp"
#include "../types.hpp"
#include "yy.hpp"

namespace json {

// ---- The refusals ----

// The refusal "invalid_params" with a detail word and a message.
Refusal invalid_params(ErrorDetail detail, std::string message);
// A member that the object does not have, or has two times. The text of the request is
// not in the message.
Refusal unknown_parameter();
// A necessary member that is not there.
Refusal missing_parameter(std::string_view name);
// A value that is not of the kind `kind`: "text", "an object", "a list".
Refusal wrong_type(std::string_view kind, std::string_view name);
// A text with a number of bytes that is not permitted.
Refusal wrong_length(std::string_view name);
// A number that is not in its range.
Refusal wrong_number(std::string_view name);
// A list with more items than permitted.
Refusal too_many_items(std::string_view name);

// ---- The members of an object ----

// The `params` object of a request line and the document that owns it. `object` is
// nullptr for a request with no `params`: it has the parameters of an empty object.
struct Params {
    Doc doc;
    yyjson_val *object = nullptr;
};

// The parameters of a request line that json::read_request checked.
Params read_params(const std::string &line);

// The members of a JSON object, one at a time in the order of the text.
struct Members {
    yyjson_obj_iter iterator;
    // The names that take() accepted.
    std::vector<std::string_view> taken;
    // The member that next() went to.
    std::string_view name;
    yyjson_val *value = nullptr;

    // Goes to the next member. False after the last one.
    bool next();
    // True if the member has the name `known` and no member before it had this name.
    bool take(std::string_view known);
    // Throws the Refusal "missing_parameter" if no member had the name `necessary`.
    void expect(std::string_view necessary) const;
};

// The members of `value`. Throws the Refusal "wrong_type" if it is not a JSON object.
Members expect_members(yyjson_val *value, std::string_view name);

// The members of the parameters of a request: of `params`, or none for no `params`.
Members members_of_params(const Params &params);

// ---- The values ----
//
// Each function throws the Refusal "wrong_type" for a value of a different type, also
// null, and "out_of_range" for a value out of its limits. `name` is the name of the
// member for the message.

// A text of each length.
std::string expect_any_text(yyjson_val *value, std::string_view name);
// A text of 1 to `max_bytes` bytes.
std::string expect_text(yyjson_val *value, std::string_view name, size_t max_bytes);
// A text of 1 to 16 bytes: a word of a list. The caller refuses a word that is not known.
std::string expect_word(yyjson_val *value, std::string_view name);
bool expect_bool(yyjson_val *value, std::string_view name);
// An integer from `minimum` to `maximum`.
int64_t expect_integer(yyjson_val *value, std::string_view name, int64_t minimum, int64_t maximum);
// The items of a list.
std::vector<yyjson_val *> expect_items(yyjson_val *value, std::string_view name);
// A list of texts of 1 to `max_bytes` bytes each.
std::vector<std::string> expect_texts(yyjson_val *value, std::string_view name, size_t max_bytes);

// ---- The shapes that more than one method has (decode_shapes.cpp) ----

NameId read_name_id(yyjson_val *value, std::string_view name);
// An item of the list `attributes`.
Attribute read_attribute(yyjson_val *value);
// The member `status`.
Status read_status(yyjson_val *value);
// The shape `Element`. Its checks are in a fixed order, each with its own detail, as
// SPECIFICATION.md, section 7, tells.
CallerElement read_element(yyjson_val *value);
// A list of elements.
std::vector<CallerElement> read_elements(yyjson_val *value, std::string_view name);
// The shape `AttributeValue`: text, null, or an object with one of three forms.
AttributeValue read_attribute_value(yyjson_val *value);
// The member `message` of a verify method: the member `binding` selects the form.
MessageInput read_message(yyjson_val *value);
// The member `message` of response.verify, which has only the binding "post".
PostInput read_post_message(yyjson_val *value);

} // namespace json
