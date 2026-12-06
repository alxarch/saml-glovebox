// Reads the parameters of a method. Each function throws the Refusal "invalid_params" for a
// parameter that is not correct. `params` is the JSON object of the request, or nullptr if
// the request has no `params`.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <yyjson.h>

namespace json {

// Refuses a parameter whose name is not in `names`. Each method calls this first: a wrong
// name of a parameter must not be ignored.
void allow_params(yyjson_val *params, const std::vector<std::string> &names);

// The value of a text parameter that is necessary.
std::string require_text(yyjson_val *params, const std::string &name);

// The value of a text parameter that is not necessary, or nothing if the request does not
// have it. The value can have `max_bytes`, and must not be empty.
std::optional<std::string> optional_text(yyjson_val *params, const std::string &name,
                                         size_t max_bytes);

// The value of an integer parameter that is necessary, from `minimum` to `maximum`.
int64_t require_integer(yyjson_val *params, const std::string &name, int64_t minimum,
                        int64_t maximum);

// The functions below read a member of a JSON object that is not necessary. They return
// nothing if the object does not have the member, and throw the Refusal "invalid_params"
// if the member has a wrong type. `object` can be nullptr.
std::optional<bool> optional_bool(yyjson_val *object, const std::string &name);
std::optional<int64_t> optional_integer(yyjson_val *object, const std::string &name,
                                        int64_t minimum, int64_t maximum);
// A member that is a JSON object, or nullptr.
yyjson_val *optional_object(yyjson_val *object, const std::string &name);
// A member that is a JSON array, or nullptr.
yyjson_val *optional_array(yyjson_val *object, const std::string &name);
// The items of a JSON array (or of nullptr: no items) as a list.
std::vector<yyjson_val *> array_items(yyjson_val *array);
// The text of each item of a member that is an array of text.
std::vector<std::string> optional_texts(yyjson_val *object, const std::string &name,
                                        size_t max_bytes);

} // namespace json
