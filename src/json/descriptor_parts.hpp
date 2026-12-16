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
#include <vector>

#include <rfl.hpp>
#include <rfl/json.hpp>

#include "../algorithms.hpp"
#include "../descriptor_forms.hpp"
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
// The form of each text is one predicate of descriptor_forms.cpp. The JSON validator calls
// the same function that the XML reader, metadata.describe and the extension checks call.
// It has no second pattern of its own.

template <bool (*Validate)(std::string_view), class NameLiteral> struct FormValidator {
    using Name = NameLiteral;

    static bool validate(const std::string &text) {
        return Validate(text);
    }
};

using UriPattern = FormValidator<is_uri, rfl::Literal<"an absolute URI">>;
using HttpUrlPattern = FormValidator<is_http_url, rfl::Literal<"an http or https URL">>;
using LangPattern = FormValidator<is_lang, rfl::Literal<"a language tag">>;
using TextPattern =
    FormValidator<is_text, rfl::Literal<"a text with no white space at its ends">>;
using TokenPattern = FormValidator<is_token, rfl::Literal<"a text with no white space">>;
using PathPattern = FormValidator<is_text, rfl::Literal<"a path with no white space at its ends">>;
using DerBase64Pattern =
    FormValidator<is_der_base64, rfl::Literal<"base64 text with no white space">>;
using LogoUrlPattern = FormValidator<
    is_logo_url, rfl::Literal<"an http or https URL, or a data URL of an image">>;
using KeywordPattern = FormValidator<is_keyword, rfl::Literal<"a keyword">>;
using ExtensionNamePattern =
    FormValidator<is_extension_name, rfl::Literal<"an XML name with no prefix">>;
using ExtensionValuePattern =
    FormValidator<is_extension_value, rfl::Literal<"a value of an extension">>;
using AttributeValuePattern =
    FormValidator<is_text, rfl::Literal<"a text with no white space at its ends">>;
using NodeCountryPattern =
    FormValidator<is_node_country, rfl::Literal<"an ISO 3166-1 alpha-2 code">>;
using EmailPattern = FormValidator<is_mailto, rfl::Literal<"a mailto: URI">>;
using UtcTimePattern = FormValidator<is_utc_time, rfl::Literal<"a UTC time">>;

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
// The reader of an array that names the index of an item in an error. reflect-cpp reads a
// vector item by item and reports no index: a pointer that the error gives could not name
// the item.
template <class Vector> struct IndexedArrayReader {
    using Item = typename Vector::value_type;
    const ReflectReader *reader;
    Vector *items;
    mutable size_t index = 0;

    std::optional<rfl::Error> read(const ReflectInput &value) const {
        rfl::Result<Item> item = ReflectParser<Item>::read(*reader, value);
        if (!item) {
            return rfl::Error("Array item " + std::to_string(index) + ": " +
                              item.error().what());
        }
        items->push_back(std::move(item.value()));
        index = index + 1;
        return std::nullopt;
    }
};

template <class Vector>
rfl::Result<Vector> read_indexed_array(const ReflectReader &reader, const ReflectInput &var) {
    rfl::Result<typename ReflectReader::InputArrayType> array = reader.to_array(var);
    if (!array) {
        return rfl::error(array.error().what());
    }
    Vector items;
    IndexedArrayReader<Vector> array_reader = {
        .reader = &reader,
        .items = &items,
    };
    if (std::optional<rfl::Error> error = reader.read_array(array_reader, array.value())) {
        return rfl::error(error->what());
    }
    return items;
}

template <class List> struct ListPart {
    using Vector = decltype(List::items);
    static rfl::Result<List> read(const ReflectReader &reader, const ReflectInput &var);
    static void write(const ReflectWriter &writer, const List &value, const JsonObject &parent);
};

template <class List>
rfl::Result<List> ListPart<List>::read(const ReflectReader &reader, const ReflectInput &var) {
    return read_indexed_array<Vector>(reader, var)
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

// The list of profiles is a plain std::vector in the model: the same reader with the index.
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, std::vector<profiles::Profile>,
              ::json::ReflectProcessors> {
    using InputVarType = typename ::json::ReflectReader::InputVarType;

    static rfl::Result<std::vector<profiles::Profile>> read(const ::json::ReflectReader &reader,
                                                            const InputVarType &var) {
        return ::json::read_indexed_array<std::vector<profiles::Profile>>(reader, var);
    }

    template <class P>
    static void write(const ::json::ReflectWriter &writer,
                      const std::vector<profiles::Profile> &value, const P &parent) {
        rfl::parsing::VectorParser<::json::ReflectReader, ::json::ReflectWriter,
                                   std::vector<profiles::Profile>,
                                   ::json::ReflectProcessors>::write(writer, value, parent);
    }
};

} // namespace rfl::parsing
