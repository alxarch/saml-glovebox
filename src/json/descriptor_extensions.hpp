// The parsers of the extension elements, four levels of them, and their mirror structs.
// descriptor_extensions.cpp has the parts (descriptor_parts.hpp) and the conversions of the
// mirror structs.
#pragma once

#include <optional>
#include <variant>

#include <rfl.hpp>

#include "../descriptor_model_extensions.hpp"
#include "descriptor_parts.hpp"
#include "reflect.hpp"

namespace json {

// ---- The mirror structs of the members whose JSON name differs ----
//
// `namespace` is a keyword of C++, so the model calls the namespace of an extension element
// `namespace_uri`. A mirror struct states the JSON name of that member. The static assertion
// in descriptor_extensions.cpp stops the build when the number of fields of the model
// changes.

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

// The JSON type of the union of each level: its forms, and the name of its tag member. The
// word of each form is the `Tag` of its mirror struct.
using JsonExtension1 =
    rfl::TaggedUnion<"content", ExtensionEmptyJson, ExtensionTextJson, ExtensionElements1Json>;
using JsonExtension2 =
    rfl::TaggedUnion<"content", ExtensionEmptyJson, ExtensionTextJson, ExtensionElements2Json>;
using JsonExtension3 =
    rfl::TaggedUnion<"content", ExtensionEmptyJson, ExtensionTextJson, ExtensionElements3Json>;
using JsonExtension4 = rfl::TaggedUnion<"content", ExtensionLeafEmptyJson, ExtensionLeafTextJson>;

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

// The parts of this group, in descriptor_extensions.cpp. These declarations stop each other
// file from making their code.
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

namespace rfl::parsing {

// The parts: one full specialization for each value and each union, for the reader, the
// writer and the processors of the descriptor.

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
