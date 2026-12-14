// The templates of the parts of the descriptor that do not name a struct of the model: the
// parser of a word of an enum, the patterns of the values, and the parts of a text, a
// number, a list and a union. The header of each group of the model includes it
// (descriptor_texts.hpp, descriptor_keys.hpp, ...). It does not include descriptor_model.hpp:
// a change of a struct does not change it.
//
// The parts. reflect-cpp makes the read of a struct `always_inline`, so the read of the root
// object puts the code of each struct of the model in one function, and `extern template`
// does not stop that. Here each struct and each union that is a member of a different struct
// is a part: its read and its write are functions that are not inline (StructPart,
// UnionPart, MirrorPart), and the .cpp file of its group has their code (descriptor_texts.cpp,
// descriptor_keys.cpp, ...). A file compiles the members of its own structs only, and calls
// the functions of the parts that are in different files.
//
// A group header has the parsers of its types, and includes the group headers of the types
// of its members. A file that reads or writes a struct of the model includes the header of
// its group: with no parser of a type, reflect-cpp reads the type with no check.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

#include <rfl.hpp>
#include <rfl/json.hpp>

#include "../algorithms.hpp"
#include "../items.hpp"
#include "../profiles/profiles.hpp"
#include "../words.hpp"
#include "reflect.hpp"

namespace json {

// ---- The parser of a word of an enum ----
//
// The JSON of an `enum class` of fixed words is the text of its word. `Text` gives the word
// of a value and `Word` gives the value of a word; both are functions of words.hpp or of
// algorithms.hpp, so the words are stated once. It is small, so it stays inline.

template <class R, class W, class Enum, class ProcessorsType, std::string_view (*Text)(Enum),
          std::optional<Enum> (*Word)(std::string_view)>
struct WordParser {
    using InputVarType = typename R::InputVarType;

    // The value of the JSON text `var`, or an error if the text is not a word of the list.
    static rfl::Result<Enum> read(const R &reader, const InputVarType &var) {
        using Node = rfl::Result<Enum>;
        return rfl::parsing::Parser<R, W, std::string, ProcessorsType>::read(reader, var)
            .and_then([](const std::string &text) -> Node {
                std::optional<Enum> value = Word(text);
                if (!value.has_value()) {
                    return rfl::error("the text is not a word of the list");
                }
                return value.value();
            });
    }

    // Writes the word of `value` into `parent`.
    template <class P> static void write(const W &writer, const Enum &value, const P &parent) {
        rfl::parsing::Parser<R, W, std::string, ProcessorsType>::write(
            writer, std::string(Text(value)), parent);
    }
};

// ---- The values with a form and the lists with a number of items ----
//
// The patterns of descriptor.schema.json for ctre: a full match of the bytes, \xHH for a
// byte, and "-" escaped in a class. A byte of 0x80 or more is a part of a character that is
// not ASCII, and agrees with a class with "^". A pattern has no lookahead over the full
// text: ctre goes one level deeper for each byte there, and a long text overflows the
// stack. Each pattern agrees with the same texts as the pattern of the schema.

using UriPattern =
    rfl::PatternValidator<R"(^[A-Za-z][A-Za-z0-9+.\-]*:[^\x00-\x20\x7f]+$)", "an absolute URI">;
using HttpUrlPattern =
    rfl::PatternValidator<R"(^https?://[^\x00-\x20\x7f]+$)", "an http or https URL">;
using LangPattern =
    rfl::PatternValidator<R"(^[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*$)", "a language tag">;
// The definition `text`: parts with no white space and no control character, with white
// space between two parts.
using TextPattern = rfl::PatternValidator<R"(^[^\x00-\x20]+([ \t\r\n]+[^\x00-\x20]+)*$)",
                                          "a text with no white space at its ends">;
using TokenPattern = rfl::PatternValidator<R"(^[^\x00-\x20\x7f]+$)", "a text with no white space">;
using PathPattern = rfl::PatternValidator<R"(^[^\x00-\x20]+([ \t\r\n]+[^\x00-\x20]+)*$)",
                                          "a path with no white space at its ends">;
using DerBase64Pattern =
    rfl::PatternValidator<R"(^([A-Za-z0-9+/]{4})+([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$)",
                          "base64 text with no white space">;
using LogoUrlPattern = rfl::PatternValidator<
    R"(^(https?://[^\x00-\x20\x7f]+|data:image/(png|jpeg|gif|webp)[;,][^\x00-\x20\x7f]*)$)",
    "an http or https URL, or a data URL of an image">;
using KeywordPattern = rfl::PatternValidator<R"(^[^\x00-\x20+]+( [^\x00-\x20+]+)*$)", "a keyword">;
using ExtensionNamePattern =
    rfl::PatternValidator<R"(^[A-Za-z_][A-Za-z0-9._\-]*$)", "an XML name with no prefix">;
// The definition `extension_value`: the two forms of the schema, with and without a line
// feed at the end, are one class of characters.
using ExtensionValuePattern =
    rfl::PatternValidator<R"(^[^\x00-\x08\x0b\x0c\x0e-\x1f]*$)", "a value of an extension">;
using AttributeValuePattern =
    rfl::PatternValidator<R"(^([^\x00-\x20]+([ \t\r\n]+[^\x00-\x20]+)*)?$)",
                          "a text with no white space at its ends">;
using NodeCountryPattern = rfl::PatternValidator<R"(^[A-Z]{2}$)", "an ISO 3166-1 alpha-2 code">;
using EmailPattern = rfl::PatternValidator<R"(^mailto:[^\x00-\x20\x7f]+$)", "a mailto: URI">;
using UtcTimePattern =
    rfl::PatternValidator<R"(^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$)",
                          "a UTC time">;

// The characters of a text that the schema counts: the code points of UTF-8, not the bytes
// (descriptor_texts.cpp).
size_t text_characters(std::string_view text);

// The first characters of a text for an error message: 32 bytes at most, with "..." if the
// text is longer. A long value is not repeated in the message.
std::string short_prefix(std::string_view text);

// A struct of the model with one text field, `text`: the JSON is a string of
// `MinCharacters` to `MaxCharacters` characters that agrees with `Pattern`. The write does
// not examine the value.
template <class Value, class Pattern, size_t MinCharacters, size_t MaxCharacters> struct TextPart {
    static rfl::Result<Value> read(const ReflectReader &reader, const ReflectInput &var);
    static void write(const ReflectWriter &writer, const Value &value, const JsonObject &parent);
    static void write(const ReflectWriter &writer, const Value &value, const JsonArray &parent);
};

template <class Value, class Pattern, size_t MinCharacters, size_t MaxCharacters>
rfl::Result<Value>
TextPart<Value, Pattern, MinCharacters, MaxCharacters>::read(const ReflectReader &reader,
                                                             const ReflectInput &var) {
    return ReflectParser<std::string>::read(reader, var)
        .and_then([](std::string &&text) -> rfl::Result<Value> {
            size_t count = text_characters(text);
            if (count < MinCharacters || count > MaxCharacters) {
                return rfl::error("the length of the text '" + short_prefix(text) +
                                  "' is not permitted");
            }
            if (!Pattern::validate(text)) {
                using Name = typename Pattern::Name;
                return rfl::error("the text '" + short_prefix(text) +
                                  "' does not have the form of " + Name().str());
            }
            return Value{.text = std::move(text)};
        });
}

template <class Value, class Pattern, size_t MinCharacters, size_t MaxCharacters>
void TextPart<Value, Pattern, MinCharacters, MaxCharacters>::write(const ReflectWriter &writer,
                                                                   const Value &value,
                                                                   const JsonObject &parent) {
    ReflectParser<std::string>::write(writer, value.text, parent);
}

template <class Value, class Pattern, size_t MinCharacters, size_t MaxCharacters>
void TextPart<Value, Pattern, MinCharacters, MaxCharacters>::write(const ReflectWriter &writer,
                                                                   const Value &value,
                                                                   const JsonArray &parent) {
    ReflectParser<std::string>::write(writer, value.text, parent);
}

// A struct of the model with one number field, `number`: the JSON is an integer from
// `Minimum` to `Maximum`. The write does not examine the value.
template <class Value, int64_t Minimum, int64_t Maximum> struct NumberPart {
    static rfl::Result<Value> read(const ReflectReader &reader, const ReflectInput &var);
    static void write(const ReflectWriter &writer, const Value &value, const JsonObject &parent);
};

template <class Value, int64_t Minimum, int64_t Maximum>
rfl::Result<Value> NumberPart<Value, Minimum, Maximum>::read(const ReflectReader &reader,
                                                             const ReflectInput &var) {
    return ReflectParser<int64_t>::read(reader, var)
        .and_then([](int64_t number) -> rfl::Result<Value> {
            if (number < Minimum || number > Maximum) {
                return rfl::error("the number " + std::to_string(number) + " is out of range");
            }
            return Value{.number = number};
        });
}

template <class Value, int64_t Minimum, int64_t Maximum>
void NumberPart<Value, Minimum, Maximum>::write(const ReflectWriter &writer, const Value &value,
                                                const JsonObject &parent) {
    ReflectParser<int64_t>::write(writer, value.number, parent);
}

// A list of the model with its limits, `Items<Item, Min, Max>` (items.hpp): the JSON is an
// array of `Min` to `Max` items. The write does not examine the number, and a list with no
// item is not written: a descriptor has none, and the projection of metadata.describe
// (encode_metadata.cpp) does not write one.
template <class List> struct ListPart {
    using Vector = decltype(List::items);
    static rfl::Result<List> read(const ReflectReader &reader, const ReflectInput &var);
    static void write(const ReflectWriter &writer, const List &value, const JsonObject &parent);
};

template <class List>
rfl::Result<List> ListPart<List>::read(const ReflectReader &reader, const ReflectInput &var) {
    return ReflectParser<Vector>::read(reader, var)
        .and_then([](Vector &&items) -> rfl::Result<List> {
            if (items.size() < List::min_items || items.size() > List::max_items) {
                return rfl::error("the number of items is not permitted");
            }
            return List{.items = std::move(items)};
        });
}

template <class List>
void ListPart<List>::write(const ReflectWriter &writer, const List &value,
                           const JsonObject &parent) {
    if (value.items.empty()) {
        return;
    }
    ReflectParser<Vector>::write(writer, value.items, parent);
}

// A union of the model. It is a std::variant, and reflect-cpp reads and writes the tagged
// union `Json` of the same forms. A form is selected by its tag, so no form is tried.
template <class Variant, class Json> struct UnionPart {
    static rfl::Result<Variant> read(const ReflectReader &reader, const ReflectInput &var);
    static void write(const ReflectWriter &writer, const Variant &value, const JsonObject &parent);
    static void write(const ReflectWriter &writer, const Variant &value, const JsonArray &parent);
};

template <class Variant, class Json>
rfl::Result<Variant> UnionPart<Variant, Json>::read(const ReflectReader &reader,
                                                    const ReflectInput &var) {
    return ReflectParser<Json>::read(reader, var).transform([](const Json &value) {
        return value.variant().visit([](const auto &form) { return Variant(form); });
    });
}

template <class Variant, class Json>
void UnionPart<Variant, Json>::write(const ReflectWriter &writer, const Variant &value,
                                     const JsonObject &parent) {
    std::visit([&writer, &parent](
                   const auto &form) { ReflectParser<Json>::write(writer, Json(form), parent); },
               value);
}

template <class Variant, class Json>
void UnionPart<Variant, Json>::write(const ReflectWriter &writer, const Variant &value,
                                     const JsonArray &parent) {
    std::visit([&writer, &parent](
                   const auto &form) { ReflectParser<Json>::write(writer, Json(form), parent); },
               value);
}

} // namespace json

namespace rfl::parsing {

// The words of the enums: one partial specialization for each enum class.

template <class R, class W, class ProcessorsType>
struct Parser<R, W, profiles::Profile, ProcessorsType>
    : ::json::WordParser<R, W, profiles::Profile, ProcessorsType, profiles::name,
                         profiles::from_text> {};

template <class R, class W, class ProcessorsType>
struct Parser<R, W, ContactType, ProcessorsType>
    : ::json::WordParser<R, W, ContactType, ProcessorsType, contact_type_text,
                         contact_type_from_text> {};

template <class R, class W, class ProcessorsType>
struct Parser<R, W, Binding, ProcessorsType>
    : ::json::WordParser<R, W, Binding, ProcessorsType, binding_text, binding_from_text> {};

template <class R, class W, class ProcessorsType>
struct Parser<R, W, SpType, ProcessorsType>
    : ::json::WordParser<R, W, SpType, ProcessorsType, sp_type_text, sp_type_from_text> {};

template <class R, class W, class ProcessorsType>
struct Parser<R, W, XsiType, ProcessorsType>
    : ::json::WordParser<R, W, XsiType, ProcessorsType, xsi_type_name, xsi_type_from_name> {};

template <class R, class W, class ProcessorsType>
struct Parser<R, W, EncryptionMethod, ProcessorsType>
    : ::json::WordParser<R, W, EncryptionMethod, ProcessorsType, encryption_method_word,
                         encryption_method_from_word> {};

template <class R, class W, class ProcessorsType>
struct Parser<R, W, KeyTransportAlgorithm, ProcessorsType>
    : ::json::WordParser<R, W, KeyTransportAlgorithm, ProcessorsType, key_transport_text,
                         key_transport_from_text> {};

template <class R, class W, class ProcessorsType>
struct Parser<R, W, SignatureMethod, ProcessorsType>
    : ::json::WordParser<R, W, SignatureMethod, ProcessorsType, signature_method_word,
                         signature_method_from_word> {};

template <class R, class W, class ProcessorsType>
struct Parser<R, W, DigestMethod, ProcessorsType>
    : ::json::WordParser<R, W, DigestMethod, ProcessorsType, digest_method_word,
                         digest_method_from_word> {};

// One partial specialization for all lists with limits. The explicit instance of the
// ListPart of each list is in the .cpp file of its group, as for the other parts.
template <class Item, size_t Min, size_t Max>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Items<Item, Min, Max>,
              ::json::ReflectProcessors> : ::json::ListPart<Items<Item, Min, Max>> {};

} // namespace rfl::parsing
