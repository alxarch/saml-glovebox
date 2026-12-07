// The mapping of the descriptor model (descriptor_model.hpp) to JSON for reflect-cpp: the
// words of the enums, the tags of the unions, the JSON names that differ from the C++
// names, and the root object of the document. descriptor.cpp reads and writes a descriptor
// with it. Only the files src/json/descriptor*.cpp include this header.
//
// reflect-cpp takes the structure of a `struct` from its fields alone. This header adds the
// things that a C++ type cannot state:
// - the word of each value of an `enum class` in the JSON: the functions of words.hpp and
//   algorithms.hpp, which the mapping calls;
// - the tag of each union: a std::variant has none, so a union is read and written as an
//   `rfl::TaggedUnion` of its forms, which reads the tag member of the JSON. The word of the
//   tag of each form is in this header (`make_tag`), and not in the model;
// - the name of a member, where the JSON name is not the C++ name: `namespace_uri` is
//   `namespace` in the JSON. The mirror structs of this header state that name.
//
// The parts. reflect-cpp makes the read of a struct `always_inline`, so the read of the root
// object puts the code of each struct of the model in one function, and `extern template`
// does not stop that. Here each struct and each union that is a member of a different struct
// is a part: its read and its write are functions that are not inline (StructPart,
// UnionPart, MirrorPart), and the .cpp file of its group has their code (descriptor_texts.cpp,
// descriptor_keys.cpp, ...). A file compiles the members of its own structs only, and calls
// the functions of the parts that are in different files.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <rfl.hpp>
#include <rfl/json.hpp>

#include "../descriptor_model.hpp"

// ---- The word of the tag of each form of a union ----
//
// A TaggedUnion gets the word of a form from rfl::internal::make_tag. The forms of the model
// have their tag as a constant of an enum, and no type for the word, so this header gives
// the word of each form here. The model has no type of reflect-cpp.

namespace rfl::internal {

template <> inline auto make_tag<"type", TextValue>(const TextValue & /*form*/) noexcept {
    return Literal<"text">();
}

template <> inline auto make_tag<"type", TypedTextValue>(const TypedTextValue & /*form*/) noexcept {
    return Literal<"typed_text">();
}

template <>
inline auto make_tag<"source", CertificateFile>(const CertificateFile & /*form*/) noexcept {
    return Literal<"file">();
}

template <>
inline auto make_tag<"source", CertificateInline>(const CertificateInline & /*form*/) noexcept {
    return Literal<"inline">();
}

template <> inline auto make_tag<"use", SigningKey>(const SigningKey & /*form*/) noexcept {
    return Literal<"signing">();
}

template <> inline auto make_tag<"use", EncryptionKey>(const EncryptionKey & /*form*/) noexcept {
    return Literal<"encryption">();
}

template <>
inline auto
make_tag<"use", SigningAndEncryptionKey>(const SigningAndEncryptionKey & /*form*/) noexcept {
    return Literal<"signing_and_encryption">();
}

template <> inline auto make_tag<"match", LiteralScope>(const LiteralScope & /*form*/) noexcept {
    return Literal<"literal">();
}

template <> inline auto make_tag<"match", RegexpScope>(const RegexpScope & /*form*/) noexcept {
    return Literal<"regexp">();
}

} // namespace rfl::internal

namespace json {

// The reader and the writer of JSON: yyjson 0.13.0, the library of the executable.
using ReflectReader = rfl::json::Reader;
using ReflectWriter = rfl::json::Writer;
using ReflectInput = rfl::json::Reader::InputVarType;

// The processors of the descriptor: an object has no member that its struct does not have,
// and the first problem stops the read. A member that is not there and a value of another
// type are problems in every case. Each read and each write uses this type, so the code of a
// struct is made one time.
using ReflectProcessors = rfl::Processors<rfl::NoExtraFields, rfl::FailFast>;

// The parser of a type for the reader, the writer and the processors of the descriptor.
template <class T>
using ReflectParser = rfl::parsing::Parser<ReflectReader, ReflectWriter, T, ReflectProcessors>;

// The two parents that a part is written into: the object of a parent and the array that
// holds it.
using JsonObject = rfl::parsing::Parent<ReflectWriter>::Object;
using JsonArray = rfl::parsing::Parent<ReflectWriter>::Array;

// ---- The root object of the document ----
//
// The three members that are constants of the descriptor, the tag of the role, and the
// members of the role, which are members of the same object. The role is a literal here:
// the document has exactly one word for each form, and reflect-cpp checks it.

struct SpRootJson {
    std::string document;
    int64_t version = 0;
    std::string protocol;
    rfl::Literal<"sp"> role;
    rfl::Flatten<SpDescriptor> form;
};

struct IdpRootJson {
    std::string document;
    int64_t version = 0;
    std::string protocol;
    rfl::Literal<"idp"> role;
    rfl::Flatten<IdpDescriptor> form;
};

// The root object of `root`, or the error of reflect-cpp (descriptor_sp.cpp and
// descriptor_idp.cpp).
rfl::Result<SpRootJson> read_sp_root(const ReflectInput &root);
rfl::Result<IdpRootJson> read_idp_root(const ReflectInput &root);

// The JSON text of `root`, with two spaces for each level, and no line feed at the end.
std::string write_sp_root(const SpRootJson &root);
std::string write_idp_root(const IdpRootJson &root);

// ---- The mirror structs of the members whose JSON name differs ----
//
// `namespace` is a keyword of C++, so the model calls the namespace of an extension element
// `namespace_uri`. A mirror struct states the JSON name of that member. The static assertion
// in its Reflector stops the build when the number of fields of the model changes.

struct DescriptorXsiTypeJson {
    rfl::Rename<"namespace", XsiNamespace> namespace_uri;
    XsiType name = XsiType::STRING;
};

struct ExtensionEmptyJson {
    using Tag = rfl::Literal<"empty">;
    rfl::Rename<"namespace", ExtensionNamespace> namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
};

struct ExtensionTextJson {
    using Tag = rfl::Literal<"text">;
    rfl::Rename<"namespace", ExtensionNamespace> namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionTextValue text;
};

struct ExtensionLeafEmptyJson {
    using Tag = rfl::Literal<"empty">;
    rfl::Rename<"namespace", ExtensionNamespace> namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
};

struct ExtensionLeafTextJson {
    using Tag = rfl::Literal<"text">;
    rfl::Rename<"namespace", ExtensionNamespace> namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionTextValue text;
};

struct ExtensionElements1Json {
    using Tag = rfl::Literal<"elements">;
    rfl::Rename<"namespace", ExtensionNamespace> namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionList2 elements;
};

struct ExtensionElements2Json {
    using Tag = rfl::Literal<"elements">;
    rfl::Rename<"namespace", ExtensionNamespace> namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionList3 elements;
};

struct ExtensionElements3Json {
    using Tag = rfl::Literal<"elements">;
    rfl::Rename<"namespace", ExtensionNamespace> namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionList4 elements;
};

// The two conversions of a mirror struct: the struct of the model of its JSON form, and the
// JSON form of a struct of the model (descriptor_extensions.cpp).
ExtensionEmpty to_model(const ExtensionEmptyJson &value);
ExtensionText to_model(const ExtensionTextJson &value);
ExtensionLeafEmpty to_model(const ExtensionLeafEmptyJson &value);
ExtensionLeafText to_model(const ExtensionLeafTextJson &value);
ExtensionElements1 to_model(const ExtensionElements1Json &value);
ExtensionElements2 to_model(const ExtensionElements2Json &value);
ExtensionElements3 to_model(const ExtensionElements3Json &value);

ExtensionEmptyJson to_json_form(const ExtensionEmpty &value);
ExtensionTextJson to_json_form(const ExtensionText &value);
ExtensionLeafEmptyJson to_json_form(const ExtensionLeafEmpty &value);
ExtensionLeafTextJson to_json_form(const ExtensionLeafText &value);
ExtensionElements1Json to_json_form(const ExtensionElements1 &value);
ExtensionElements2Json to_json_form(const ExtensionElements2 &value);
ExtensionElements3Json to_json_form(const ExtensionElements3 &value);

// ---- The strings of the two enums that are not words (descriptor_texts.cpp) ----

// The namespace of an xsi:type: "http://www.w3.org/2001/XMLSchema".
std::string_view xsi_namespace_text(XsiNamespace namespace_uri);

// The word of the binding of an assertion consumer service: "post".
std::string_view assertion_consumer_binding_text(AssertionConsumerBinding binding);

// ---- The JSON type of each union ----
//
// Its forms, and the name of its tag member. The word of each form is its `make_tag` above
// or the `Tag` of its mirror struct.
using JsonAttributeValue = rfl::TaggedUnion<"type", TextValue, TypedTextValue>;
using JsonCertificate = rfl::TaggedUnion<"source", CertificateFile, CertificateInline>;
using JsonKey = rfl::TaggedUnion<"use", SigningKey, EncryptionKey, SigningAndEncryptionKey>;
using JsonScope = rfl::TaggedUnion<"match", LiteralScope, RegexpScope>;
using JsonExtension1 =
    rfl::TaggedUnion<"content", ExtensionEmptyJson, ExtensionTextJson, ExtensionElements1Json>;
using JsonExtension2 =
    rfl::TaggedUnion<"content", ExtensionEmptyJson, ExtensionTextJson, ExtensionElements2Json>;
using JsonExtension3 =
    rfl::TaggedUnion<"content", ExtensionEmptyJson, ExtensionTextJson, ExtensionElements3Json>;
using JsonExtension4 = rfl::TaggedUnion<"content", ExtensionLeafEmptyJson, ExtensionLeafTextJson>;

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

// ---- The parts: read and write functions that are not inline ----

// A struct of the model that is a member of a different struct, or an item of a list. The
// read gets the named tuple of its fields and makes the struct of it; the write writes the
// view of its fields. The processors of the descriptor only check, they change no field.
template <class T> struct StructPart {
    static rfl::Result<T> read(const ReflectReader &reader, const ReflectInput &var);
    static void write(const ReflectWriter &writer, const T &value, const JsonObject &parent);
    static void write(const ReflectWriter &writer, const T &value, const JsonArray &parent);
};

template <class T>
rfl::Result<T> StructPart<T>::read(const ReflectReader &reader, const ReflectInput &var) {
    using Fields = rfl::named_tuple_t<T>;
    return ReflectParser<Fields>::read(reader, var).transform([](Fields &&fields) {
        return rfl::from_named_tuple<T>(std::move(fields));
    });
}

template <class T>
void StructPart<T>::write(const ReflectWriter &writer, const T &value, const JsonObject &parent) {
    using View = decltype(rfl::to_view(value));
    ReflectParser<View>::write(writer, rfl::to_view(value), parent);
}

template <class T>
void StructPart<T>::write(const ReflectWriter &writer, const T &value, const JsonArray &parent) {
    using View = decltype(rfl::to_view(value));
    ReflectParser<View>::write(writer, rfl::to_view(value), parent);
}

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
// array of `Min` to `Max` items. The write does not examine the number: metadata.describe
// writes a descriptor with no keys.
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

// A union whose JSON type has the mirror structs of its forms, because the JSON name of a
// member differs. `Json` has one form for each form of `Variant`, in the same order. A
// TaggedUnion takes the names of the members from the type of the form, and not from its
// Reflector, so the mirror is the form of the JSON type.
template <class Variant, class Json> struct MirrorPart {
    static rfl::Result<Variant> read(const ReflectReader &reader, const ReflectInput &var);
    static void write(const ReflectWriter &writer, const Variant &value, const JsonArray &parent);
};

template <class Variant, class Json>
rfl::Result<Variant> MirrorPart<Variant, Json>::read(const ReflectReader &reader,
                                                     const ReflectInput &var) {
    return ReflectParser<Json>::read(reader, var).transform([](const Json &value) {
        return value.variant().visit([](const auto &form) { return Variant(to_model(form)); });
    });
}

template <class Variant, class Json>
void MirrorPart<Variant, Json>::write(const ReflectWriter &writer, const Variant &value,
                                      const JsonArray &parent) {
    std::visit(
        [&writer, &parent](const auto &form) {
            ReflectParser<Json>::write(writer, Json(to_json_form(form)), parent);
        },
        value);
}

// The parts, each one in the .cpp file of its group. These declarations stop each other
// file from making their code.

// descriptor_texts.cpp
extern template struct TextPart<EntityId, UriPattern, 1, 1024>;
extern template struct TextPart<HttpUrl, HttpUrlPattern, 1, 2048>;
extern template struct TextPart<Lang, LangPattern, 1, 64>;
extern template struct TextPart<Text, TextPattern, 1, 2048>;
extern template struct TextPart<EmailAddress, EmailPattern, 1, 1024>;
extern template struct TextPart<UtcTime, UtcTimePattern, 1, 20>;
extern template struct ListPart<LocalizedTexts>;
extern template struct ListPart<LocalizedUrls>;
extern template struct ListPart<Items<EmailAddress, 1, 8>>;
extern template struct ListPart<Items<Text, 1, 8>>;
extern template struct ListPart<Contacts>;
extern template struct StructPart<LocalizedText>;
extern template struct StructPart<LocalizedUrl>;
extern template struct StructPart<Organization>;
extern template struct StructPart<Contact>;
extern template struct StructPart<Registration>;
extern template struct UnionPart<DescriptorAttributeValue, JsonAttributeValue>;
extern template struct StructPart<DescriptorAttribute>;
extern template struct StructPart<AttributeDeclaration>;
extern template struct TextPart<AttributeValueText, AttributeValuePattern, 0, 4096>;
extern template struct ListPart<AttributeValues>;
extern template struct ListPart<EntityAttributes>;
extern template struct ListPart<AttributeDeclarations>;

// descriptor_endpoints.cpp
extern template struct TextPart<Uri, UriPattern, 1, 2048>;
extern template struct NumberPart<EndpointIndex, 0, 65535>;
extern template struct ListPart<Items<RequestedAttribute, 1, 64>>;
extern template struct ListPart<Items<AttributeConsumingService, 1, 64>>;
extern template struct ListPart<Items<AssertionConsumerService, 1, 64>>;
extern template struct ListPart<Items<DiscoveryResponse, 1, 64>>;
extern template struct ListPart<Items<SingleSignOnService, 1, 16>>;
extern template struct ListPart<SingleLogoutServices>;
extern template struct ListPart<NameIdFormats>;
extern template struct StructPart<RequestedAttribute>;
extern template struct StructPart<AttributeConsumingService>;
extern template struct StructPart<AttributeConsumingServices>;
extern template struct StructPart<AssertionConsumerService>;
extern template struct StructPart<AssertionConsumerServices>;
extern template struct StructPart<SingleSignOnService>;
extern template struct StructPart<SingleLogoutService>;
extern template struct StructPart<DiscoveryResponse>;
extern template struct StructPart<DiscoveryResponses>;

// descriptor_ui.cpp
extern template struct TextPart<LogoUrl, LogoUrlPattern, 1, 65536>;
extern template struct NumberPart<Pixels, 1, 100000>;
extern template struct TextPart<Keyword, KeywordPattern, 1, 256>;
extern template struct TextPart<IpHint, TokenPattern, 1, 64>;
extern template struct TextPart<DomainHint, TokenPattern, 1, 255>;
extern template struct TextPart<GeolocationHint, UriPattern, 1, 255>;
extern template struct ListPart<KeywordTexts>;
extern template struct ListPart<KeywordLists>;
extern template struct ListPart<Logos>;
extern template struct ListPart<IpHints>;
extern template struct ListPart<DomainHints>;
extern template struct ListPart<GeolocationHints>;
extern template struct StructPart<Logo>;
extern template struct StructPart<Keywords>;
extern template struct StructPart<UiInfo>;
extern template struct StructPart<DiscoHints>;
extern template struct StructPart<SpEidas>;
extern template struct StructPart<IdpEidas>;
extern template struct TextPart<NodeCountry, NodeCountryPattern, 1, 2>;
extern template struct StructPart<SigningMethodSupport>;
extern template struct StructPart<AlgorithmSupport>;

// descriptor_keys.cpp
extern template struct UnionPart<DescriptorCertificate, JsonCertificate>;
extern template struct UnionPart<DescriptorKey, JsonKey>;
extern template struct ListPart<DescriptorKeys>;
extern template struct TextPart<CertificatePath, PathPattern, 1, 4096>;
extern template struct TextPart<DerBase64, DerBase64Pattern, 1, 16384>;
extern template struct ListPart<ContentEncryptionMethods>;
extern template struct ListPart<KeyTransportMethods>;
extern template struct NumberPart<KeyBits, 256, 16384>;
extern template struct ListPart<DigestMethods>;
extern template struct ListPart<SigningMethods>;
extern template struct UnionPart<Scope, JsonScope>;
extern template struct TextPart<ScopeText, TokenPattern, 1, 255>;
extern template struct TextPart<ScopeRegexp, TokenPattern, 1, 1024>;
extern template struct ListPart<Items<Scope, 1, 64>>;

// descriptor_extensions.cpp
extern template struct TextPart<ExtensionNamespace, UriPattern, 1, 2048>;
extern template struct TextPart<ExtensionLocalName, ExtensionNamePattern, 1, 256>;
extern template struct TextPart<ExtensionValue, ExtensionValuePattern, 0, 4096>;
extern template struct TextPart<ExtensionTextValue, ExtensionValuePattern, 1, 4096>;
extern template struct ListPart<ExtensionList1>;
extern template struct ListPart<ExtensionList2>;
extern template struct ListPart<ExtensionList3>;
extern template struct ListPart<ExtensionList4>;
extern template struct MirrorPart<ExtensionElement1, JsonExtension1>;
extern template struct MirrorPart<ExtensionElement2, JsonExtension2>;
extern template struct MirrorPart<ExtensionElement3, JsonExtension3>;
extern template struct MirrorPart<ExtensionElement4, JsonExtension4>;

} // namespace json

// ---- The parser of each type of the model ----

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

// The namespace of an xsi:type, and the binding of an assertion consumer service: one word
// each, so the read has no list to compare with.

template <class R, class W, class ProcessorsType>
struct Parser<R, W, XsiNamespace, ProcessorsType> {
    using InputVarType = typename R::InputVarType;

    static Result<XsiNamespace> read(const R &reader, const InputVarType &var) {
        using Node = Result<XsiNamespace>;
        return Parser<R, W, std::string, ProcessorsType>::read(reader, var)
            .and_then([](const std::string &text) -> Node {
                if (text != ::json::xsi_namespace_text(XsiNamespace::XML_SCHEMA)) {
                    return error("the namespace is not http://www.w3.org/2001/XMLSchema");
                }
                return XsiNamespace::XML_SCHEMA;
            });
    }

    template <class P>
    static void write(const W &writer, const XsiNamespace &value, const P &parent) {
        Parser<R, W, std::string, ProcessorsType>::write(
            writer, std::string(::json::xsi_namespace_text(value)), parent);
    }
};

template <class R, class W, class ProcessorsType>
struct Parser<R, W, AssertionConsumerBinding, ProcessorsType> {
    using InputVarType = typename R::InputVarType;

    static Result<AssertionConsumerBinding> read(const R &reader, const InputVarType &var) {
        using Node = Result<AssertionConsumerBinding>;
        return Parser<R, W, std::string, ProcessorsType>::read(reader, var)
            .and_then([](const std::string &text) -> Node {
                if (text !=
                    ::json::assertion_consumer_binding_text(AssertionConsumerBinding::POST)) {
                    return error("the binding is not post");
                }
                return AssertionConsumerBinding::POST;
            });
    }

    template <class P>
    static void write(const W &writer, const AssertionConsumerBinding &value, const P &parent) {
        Parser<R, W, std::string, ProcessorsType>::write(
            writer, std::string(::json::assertion_consumer_binding_text(value)), parent);
    }
};

// The parts: one full specialization for each struct and each union, for the reader, the
// writer and the processors of the descriptor.

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, EntityId, ::json::ReflectProcessors>
    : ::json::TextPart<EntityId, ::json::UriPattern, 1, 1024> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Uri, ::json::ReflectProcessors>
    : ::json::TextPart<Uri, ::json::UriPattern, 1, 2048> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ScopeText, ::json::ReflectProcessors>
    : ::json::TextPart<ScopeText, ::json::TokenPattern, 1, 255> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ScopeRegexp, ::json::ReflectProcessors>
    : ::json::TextPart<ScopeRegexp, ::json::TokenPattern, 1, 1024> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, HttpUrl, ::json::ReflectProcessors>
    : ::json::TextPart<HttpUrl, ::json::HttpUrlPattern, 1, 2048> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Lang, ::json::ReflectProcessors>
    : ::json::TextPart<Lang, ::json::LangPattern, 1, 64> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Text, ::json::ReflectProcessors>
    : ::json::TextPart<Text, ::json::TextPattern, 1, 2048> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, EmailAddress, ::json::ReflectProcessors>
    : ::json::TextPart<EmailAddress, ::json::EmailPattern, 1, 1024> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, UtcTime, ::json::ReflectProcessors>
    : ::json::TextPart<UtcTime, ::json::UtcTimePattern, 1, 20> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, CertificatePath,
              ::json::ReflectProcessors>
    : ::json::TextPart<CertificatePath, ::json::PathPattern, 1, 4096> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DerBase64, ::json::ReflectProcessors>
    : ::json::TextPart<DerBase64, ::json::DerBase64Pattern, 1, 16384> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, KeyBits, ::json::ReflectProcessors>
    : ::json::NumberPart<KeyBits, 256, 16384> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, LogoUrl, ::json::ReflectProcessors>
    : ::json::TextPart<LogoUrl, ::json::LogoUrlPattern, 1, 65536> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Pixels, ::json::ReflectProcessors>
    : ::json::NumberPart<Pixels, 1, 100000> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Keyword, ::json::ReflectProcessors>
    : ::json::TextPart<Keyword, ::json::KeywordPattern, 1, 256> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, IpHint, ::json::ReflectProcessors>
    : ::json::TextPart<IpHint, ::json::TokenPattern, 1, 64> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DomainHint, ::json::ReflectProcessors>
    : ::json::TextPart<DomainHint, ::json::TokenPattern, 1, 255> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, GeolocationHint,
              ::json::ReflectProcessors>
    : ::json::TextPart<GeolocationHint, ::json::UriPattern, 1, 255> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ExtensionNamespace,
              ::json::ReflectProcessors>
    : ::json::TextPart<ExtensionNamespace, ::json::UriPattern, 1, 2048> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ExtensionLocalName,
              ::json::ReflectProcessors>
    : ::json::TextPart<ExtensionLocalName, ::json::ExtensionNamePattern, 1, 256> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ExtensionValue,
              ::json::ReflectProcessors>
    : ::json::TextPart<ExtensionValue, ::json::ExtensionValuePattern, 0, 4096> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ExtensionTextValue,
              ::json::ReflectProcessors>
    : ::json::TextPart<ExtensionTextValue, ::json::ExtensionValuePattern, 1, 4096> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeValueText,
              ::json::ReflectProcessors>
    : ::json::TextPart<AttributeValueText, ::json::AttributeValuePattern, 0, 4096> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, NodeCountry, ::json::ReflectProcessors>
    : ::json::TextPart<NodeCountry, ::json::NodeCountryPattern, 1, 2> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, EndpointIndex,
              ::json::ReflectProcessors> : ::json::NumberPart<EndpointIndex, 0, 65535> {};
// One partial specialization for all lists with limits. The explicit instance of the
// ListPart of each list is in one .cpp file, as for the other parts.
template <class Item, size_t Min, size_t Max>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Items<Item, Min, Max>,
              ::json::ReflectProcessors> : ::json::ListPart<Items<Item, Min, Max>> {};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, LocalizedText,
              ::json::ReflectProcessors> : ::json::StructPart<LocalizedText> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, LocalizedUrl, ::json::ReflectProcessors>
    : ::json::StructPart<LocalizedUrl> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Organization, ::json::ReflectProcessors>
    : ::json::StructPart<Organization> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Contact, ::json::ReflectProcessors>
    : ::json::StructPart<Contact> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Registration, ::json::ReflectProcessors>
    : ::json::StructPart<Registration> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DescriptorAttributeValue,
              ::json::ReflectProcessors>
    : ::json::UnionPart<DescriptorAttributeValue, ::json::JsonAttributeValue> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DescriptorAttribute,
              ::json::ReflectProcessors> : ::json::StructPart<DescriptorAttribute> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeDeclaration,
              ::json::ReflectProcessors> : ::json::StructPart<AttributeDeclaration> {};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, RequestedAttribute,
              ::json::ReflectProcessors> : ::json::StructPart<RequestedAttribute> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeConsumingService,
              ::json::ReflectProcessors> : ::json::StructPart<AttributeConsumingService> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeConsumingServices,
              ::json::ReflectProcessors> : ::json::StructPart<AttributeConsumingServices> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AssertionConsumerService,
              ::json::ReflectProcessors> : ::json::StructPart<AssertionConsumerService> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AssertionConsumerServices,
              ::json::ReflectProcessors> : ::json::StructPart<AssertionConsumerServices> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, SingleSignOnService,
              ::json::ReflectProcessors> : ::json::StructPart<SingleSignOnService> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, SingleLogoutService,
              ::json::ReflectProcessors> : ::json::StructPart<SingleLogoutService> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DiscoveryResponse,
              ::json::ReflectProcessors> : ::json::StructPart<DiscoveryResponse> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DiscoveryResponses,
              ::json::ReflectProcessors> : ::json::StructPart<DiscoveryResponses> {};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Logo, ::json::ReflectProcessors>
    : ::json::StructPart<Logo> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Keywords, ::json::ReflectProcessors>
    : ::json::StructPart<Keywords> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, UiInfo, ::json::ReflectProcessors>
    : ::json::StructPart<UiInfo> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DiscoHints, ::json::ReflectProcessors>
    : ::json::StructPart<DiscoHints> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, SpEidas, ::json::ReflectProcessors>
    : ::json::StructPart<SpEidas> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, IdpEidas, ::json::ReflectProcessors>
    : ::json::StructPart<IdpEidas> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, SigningMethodSupport,
              ::json::ReflectProcessors> : ::json::StructPart<SigningMethodSupport> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AlgorithmSupport,
              ::json::ReflectProcessors> : ::json::StructPart<AlgorithmSupport> {};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DescriptorCertificate,
              ::json::ReflectProcessors>
    : ::json::UnionPart<DescriptorCertificate, ::json::JsonCertificate> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DescriptorKey,
              ::json::ReflectProcessors> : ::json::UnionPart<DescriptorKey, ::json::JsonKey> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Scope, ::json::ReflectProcessors>
    : ::json::UnionPart<Scope, ::json::JsonScope> {};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ExtensionElement1,
              ::json::ReflectProcessors>
    : ::json::MirrorPart<ExtensionElement1, ::json::JsonExtension1> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ExtensionElement2,
              ::json::ReflectProcessors>
    : ::json::MirrorPart<ExtensionElement2, ::json::JsonExtension2> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ExtensionElement3,
              ::json::ReflectProcessors>
    : ::json::MirrorPart<ExtensionElement3, ::json::JsonExtension3> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ExtensionElement4,
              ::json::ReflectProcessors>
    : ::json::MirrorPart<ExtensionElement4, ::json::JsonExtension4> {};

} // namespace rfl::parsing

// ---- The JSON name of a member of the model that C++ cannot name ----

namespace rfl {

template <> struct Reflector<DescriptorXsiType> {
    using ReflType = ::json::DescriptorXsiTypeJson;
    static_assert(num_fields<DescriptorXsiType> == num_fields<ReflType>);

    static DescriptorXsiType to(const ReflType &value) {
        return DescriptorXsiType{.namespace_uri = value.namespace_uri.get(), .name = value.name};
    }

    static ReflType from(const DescriptorXsiType &value) {
        return ReflType{.namespace_uri = value.namespace_uri, .name = value.name};
    }
};

} // namespace rfl
