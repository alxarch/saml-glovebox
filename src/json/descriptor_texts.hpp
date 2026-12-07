// The parsers of the texts: the values with a form that each group uses (EntityId, Uri,
// HttpUrl, Lang, Text), the texts and the URLs with a language, the organization, the
// contacts, the registration and the attributes of the entity. descriptor_texts.cpp has
// the parts (descriptor_parts.hpp).
#pragma once

#include <string_view>

#include <rfl.hpp>

#include "../descriptor_model_texts.hpp"
#include "descriptor_parts.hpp"
#include "reflect.hpp"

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

} // namespace rfl::internal

namespace json {

// ---- The mirror struct of the member whose JSON name differs ----
//
// `namespace` is a keyword of C++, so the model calls the namespace of an xsi:type
// `namespace_uri`. The mirror struct states the JSON name of that member. The static
// assertion in its Reflector stops the build when the number of fields of the model changes.

struct DescriptorXsiTypeJson {
    rfl::Rename<"namespace", XsiNamespace> namespace_uri;
    XsiType name = XsiType::STRING;
};

// The namespace of an xsi:type: "http://www.w3.org/2001/XMLSchema".
std::string_view xsi_namespace_text(XsiNamespace namespace_uri);

// The JSON type of the union of an attribute value: its forms, and the name of its tag
// member.
using JsonAttributeValue = rfl::TaggedUnion<"type", TextValue, TypedTextValue>;

// The parts of this group, in descriptor_texts.cpp. These declarations stop each other file
// from making their code.
extern template struct TextPart<EntityId, UriPattern, 1, 1024>;
extern template struct TextPart<Uri, UriPattern, 1, 2048>;
extern template struct TextPart<HttpUrl, HttpUrlPattern, 1, 2048>;
extern template struct TextPart<Lang, LangPattern, 1, 64>;
extern template struct TextPart<Text, TextPattern, 1, 2048>;
extern template struct TextPart<EmailAddress, EmailPattern, 1, 1024>;
extern template struct TextPart<UtcTime, UtcTimePattern, 1, 20>;
extern template struct ListPart<LocalizedTexts>;
extern template struct ListPart<LocalizedUrls>;
extern template struct ListPart<EmailAddresses>;
extern template struct ListPart<TelephoneNumbers>;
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

} // namespace json

namespace rfl::parsing {

// The namespace of an xsi:type: one word, so the read has no list to compare with.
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

// The parts: one full specialization for each struct and each union, for the reader, the
// writer and the processors of the descriptor.

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, EntityId, ::json::ReflectProcessors>
    : ::json::TextPart<EntityId, ::json::UriPattern, 1, 1024> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Uri, ::json::ReflectProcessors>
    : ::json::TextPart<Uri, ::json::UriPattern, 1, 2048> {};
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
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeValueText,
              ::json::ReflectProcessors>
    : ::json::TextPart<AttributeValueText, ::json::AttributeValuePattern, 0, 4096> {};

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
