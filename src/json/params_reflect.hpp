// The mapping of the parameters of the methods (types.hpp) to JSON for reflect-cpp, for the
// files src/json/decode*.cpp only. It includes no header of the descriptor model.
//
// Each method has a mirror struct of its `params` object: the names of its members, the
// required members and the closed object come from the struct. A member with limits has a
// value type of this header, which refuses a JSON value that does not agree when
// reflect-cpp reads it:
// - ParamText: a text with a minimum and a maximum number of bytes;
// - ParamInteger: an integer from a minimum to a maximum;
// - ParamWord: a text of 1 to 16 bytes that is a word of a list;
// - ParamList: a list with a maximum number of items.
// A shape that a struct cannot state (an element, a value of an attribute, and the objects
// whose member `binding` or `mode` selects the form) has a parser of its own in
// decode_shapes.cpp. The conversions from the mirror structs to the structs of types.hpp
// set the default of each parameter that openrpc.json gives, and make the checks that need
// more than one value.
//
// The errors. The refusal of each parameter is "invalid_params" with a detail word.
// params_refusal gets the detail from the error text of reflect-cpp: a member that the
// object does not have is "unknown_parameter", a necessary member that is not there is
// "missing_parameter", and a value of a different type is "wrong_type". The parsers of this
// header give the text "<detail>: <message>", with the detail first, for example
// "out_of_range: the length of the parameter is not permitted:". A message that ends with
// ":" gets the name of the member at its end.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../limits.hpp"
#include "../refusal.hpp"
#include "../types.hpp"
#include "reflect.hpp"

namespace json {

// ---- The value types ----

// A text of `MinBytes` to `MaxBytes` bytes.
template <size_t MinBytes, size_t MaxBytes> struct ParamText {
    std::string text;
};

// An integer from `Minimum` to `Maximum`.
template <int64_t Minimum, int64_t Maximum> struct ParamInteger {
    int64_t number = 0;
};

// A text of 1 to 16 bytes that is a word of a list: `Word` gives its value. A different
// word is refused with the detail `Detail` and the message `Message`.
template <class Enum, std::optional<Enum> (*Word)(std::string_view),
          rfl::internal::StringLiteral Detail, rfl::internal::StringLiteral Message>
struct ParamWord {
    Enum value;
};

// A list of `MaxItems` items at most. More items are refused with "out_of_range".
template <class Item, size_t MaxItems> struct ParamList {
    std::vector<Item> items;
};

using Text = ParamText<1, MAX_PARAM_TEXT_BYTES>;
using EntityText = ParamText<1, MAX_ENTITY_ID_BYTES>;
using MessageIdText = ParamText<1, MAX_SIGNED_ID_BYTES>;
using RelayStateText = ParamText<1, MAX_RELAY_STATE_BYTES>;
using BindingWord =
    ParamWord<Binding, binding_from_text, "binding", "the binding must be redirect or post">;

// The parameters of a request line: the member `params` of the root object. A request
// with no `params` has the parameters of an empty object.
template <class Json> struct ParamsLine {
    Json params;
};

// The refusal "invalid_params" for the error text of reflect-cpp (decode_shapes.cpp).
Refusal params_refusal(const std::string &message);

// The mirror struct `Json` of the parameters of a request line. Throws the Refusal
// "invalid_params" for the first problem.
template <class Json> Json read_params(const std::string &line) {
    rfl::Result<ParamsLine<Json>> read = read_json<ParamsLine<Json>>(line);
    if (!read) {
        throw params_refusal(read.error().what());
    }
    return std::move(read.value().params);
}

// ---- The shapes that more than one method has ----

struct NameIdJson {
    Text value;
    std::optional<Text> format;
    std::optional<Text> name_qualifier;
    std::optional<Text> sp_name_qualifier;
    std::optional<Text> sp_provided_id;
};

struct AttributeJson {
    Text name;
    std::optional<Text> name_format;
    std::optional<Text> friendly_name;
    std::optional<std::vector<AttributeValue>> values;
};

struct StatusJson {
    Text code;
    std::optional<std::vector<Text>> sub_codes;
    std::optional<Text> message;
    std::optional<std::vector<CallerElement>> detail;
};

// The members `type` of a typed value of an attribute.
struct TypeNameJson {
    rfl::Rename<"namespace", Text> namespace_uri;
    Text name;
};

// The two forms of the member `message` of a verify method.
struct PostMessageJson {
    rfl::Literal<"post"> binding;
    std::string encoded;
};

struct RedirectMessageJson {
    rfl::Literal<"redirect"> binding;
    std::string query;
};

// The conversions to the structs of types.hpp (decode_shapes.cpp).
NameId to_params(const NameIdJson &value);
Attribute to_params(const AttributeJson &value);
Status to_params(const StatusJson &value);
// The member `status` of the parameters: the status "success" if it is not there.
Status status_of(const std::optional<StatusJson> &status);

// The texts of a list of value types.
template <size_t MinBytes, size_t MaxBytes>
std::vector<std::string>
texts_of(const std::optional<std::vector<ParamText<MinBytes, MaxBytes>>> &list) {
    std::vector<std::string> texts;
    for (const ParamText<MinBytes, MaxBytes> &item :
         list.value_or(std::vector<ParamText<MinBytes, MaxBytes>>{})) {
        texts.push_back(item.text);
    }
    return texts;
}

// The text of a value type, or nothing.
template <size_t MinBytes, size_t MaxBytes>
std::optional<std::string> text_of(const std::optional<ParamText<MinBytes, MaxBytes>> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return value.value().text;
}

// The number of a value type, or nothing.
template <int64_t Minimum, int64_t Maximum>
std::optional<int64_t> number_of(const std::optional<ParamInteger<Minimum, Maximum>> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return value.value().number;
}

// The parts, each one in decode_shapes.cpp.
extern template struct ReadPart<NameIdJson>;
extern template struct ReadPart<AttributeJson>;
extern template struct ReadPart<StatusJson>;
extern template struct ReadPart<TypeNameJson>;

} // namespace json

namespace rfl::parsing {

template <size_t MinBytes, size_t MaxBytes>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::ParamText<MinBytes, MaxBytes>,
              ::json::ReflectProcessors> {
    using Value = ::json::ParamText<MinBytes, MaxBytes>;

    static Result<Value> read(const ::json::ReflectReader &reader,
                              const ::json::ReflectInput &var) {
        Result<std::string> text = reader.to_basic_type<std::string>(var);
        if (!text) {
            return error("wrong_type: the parameter must be text:");
        }
        if (text.value().size() < MinBytes || text.value().size() > MaxBytes) {
            return error("out_of_range: the length of the parameter is not permitted:");
        }
        return Value{.text = std::move(text.value())};
    }
};

template <int64_t Minimum, int64_t Maximum>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::ParamInteger<Minimum, Maximum>,
              ::json::ReflectProcessors> {
    using Value = ::json::ParamInteger<Minimum, Maximum>;

    static Result<Value> read(const ::json::ReflectReader &reader,
                              const ::json::ReflectInput &var) {
        // A number that is too large for int64_t is an unsigned integer in yyjson.
        Result<uint64_t> whole = reader.to_basic_type<uint64_t>(var);
        if (whole) {
            if (whole.value() > static_cast<uint64_t>(Maximum)) {
                return error("out_of_range: the parameter is out of range:");
            }
        }
        Result<int64_t> number = reader.to_basic_type<int64_t>(var);
        if (!number) {
            return error("wrong_type: the parameter must be an integer:");
        }
        if (number.value() < Minimum || number.value() > Maximum) {
            return error("out_of_range: the parameter is out of range:");
        }
        return Value{.number = number.value()};
    }
};

template <class Enum, std::optional<Enum> (*Word)(std::string_view),
          rfl::internal::StringLiteral Detail, rfl::internal::StringLiteral Message>
struct Parser<::json::ReflectReader, ::json::ReflectWriter,
              ::json::ParamWord<Enum, Word, Detail, Message>, ::json::ReflectProcessors> {
    using Value = ::json::ParamWord<Enum, Word, Detail, Message>;

    static Result<Value> read(const ::json::ReflectReader &reader,
                              const ::json::ReflectInput &var) {
        Result<std::string> text = reader.to_basic_type<std::string>(var);
        if (!text) {
            return error("wrong_type: the parameter must be text:");
        }
        if (text.value().empty() || text.value().size() > 16) {
            return error("out_of_range: the length of the parameter is not permitted:");
        }
        std::optional<Enum> value = Word(text.value());
        if (!value.has_value()) {
            return error(Detail.str() + ": " + Message.str());
        }
        return Value{.value = value.value()};
    }
};

template <class Item, size_t MaxItems>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::ParamList<Item, MaxItems>,
              ::json::ReflectProcessors> {
    using Value = ::json::ParamList<Item, MaxItems>;

    static Result<Value> read(const ::json::ReflectReader &reader,
                              const ::json::ReflectInput &var) {
        return ::json::ReflectParser<std::vector<Item>>::read(reader, var)
            .and_then([](std::vector<Item> &&items) -> Result<Value> {
                if (items.size() > MaxItems) {
                    return error("out_of_range: the parameter has too many items:");
                }
                return Value{.items = std::move(items)};
            });
    }
};

template <class Json>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::ParamsLine<Json>,
              ::json::ReflectProcessors> {
    using Value = ::json::ParamsLine<Json>;

    static Result<Value> read(const ::json::ReflectReader &reader,
                              const ::json::ReflectInput &var) {
        Result<::json::ReflectInput> params = reader.to_object(var).and_then(
            [&reader](const auto &root) { return reader.get_field_from_object("params", root); });
        if (!params) {
            return ::json::read_json<Json>("{}").transform(
                [](Json &&value) { return Value{.params = std::move(value)}; });
        }
        return ::json::ReflectParser<Json>::read(reader, params.value())
            .transform([](Json &&value) { return Value{.params = std::move(value)}; });
    }
};

// The shapes with a parser of their own (decode_shapes.cpp).

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, CallerElement,
              ::json::ReflectProcessors> {
    static Result<CallerElement> read(const ::json::ReflectReader &reader,
                                      const ::json::ReflectInput &var);
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeValue,
              ::json::ReflectProcessors> {
    static Result<AttributeValue> read(const ::json::ReflectReader &reader,
                                       const ::json::ReflectInput &var);
};

// The member `message` of a verify method: the member `binding` selects the form. A
// PostInput is a message of response.verify, which has only the binding "post".
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, PostInput, ::json::ReflectProcessors> {
    static Result<PostInput> read(const ::json::ReflectReader &reader,
                                  const ::json::ReflectInput &var);
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, MessageInput,
              ::json::ReflectProcessors> {
    static Result<MessageInput> read(const ::json::ReflectReader &reader,
                                     const ::json::ReflectInput &var);
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::NameIdJson,
              ::json::ReflectProcessors> : ::json::ReadPart<::json::NameIdJson> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::AttributeJson,
              ::json::ReflectProcessors> : ::json::ReadPart<::json::AttributeJson> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::StatusJson,
              ::json::ReflectProcessors> : ::json::ReadPart<::json::StatusJson> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::TypeNameJson,
              ::json::ReflectProcessors> : ::json::ReadPart<::json::TypeNameJson> {};

} // namespace rfl::parsing
