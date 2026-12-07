// The values with a form that each part of the descriptor uses, the texts and the URLs with
// a language, the organization, the contacts, the attributes of the entity and the
// registration. A part of descriptor_model.hpp: the rules of the model are there.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <variant>

#include "items.hpp"
#include "words.hpp"


// ---- The tag of a union ----

// The tag `type` of an attribute value.
enum class AttributeValueType {
    TEXT,
    TYPED_TEXT,
};

// ---- A fixed word that is not a tag: an enum with one value ----

// The namespace of an xsi:type: always XML Schema.
enum class XsiNamespace {
    XML_SCHEMA,
};

// ---- Values with a form ----
//
// Each struct has the value of one definition of descriptor.schema.json. src/json refuses
// a JSON value that does not agree with the definition. A struct that the XML reader or a
// method makes is not examined.

// The definition `entity_id`: an absolute URI of 1 to 1024 characters. The JSON layer also
// refuses more than 1024 bytes (descriptor-ID-01).
struct EntityId {
    std::string text;
    bool operator==(const EntityId &other) const = default;
};

// The definition `uri`: an absolute URI of 1 to 2048 characters.
struct Uri {
    std::string text;
    bool operator==(const Uri &other) const = default;
};

// The definition `http_url`: "http://" or "https://" and no white space, 1 to 2048
// characters.
struct HttpUrl {
    std::string text;
    bool operator==(const HttpUrl &other) const = default;
};

// The definition `lang`: a language tag of 1 to 64 characters, for example "en" or "en-GB".
struct Lang {
    std::string text;
    bool operator==(const Lang &other) const = default;
};

// The definition `text`: 1 to 2048 characters, with no white space at the start or at the
// end.
struct Text {
    std::string text;
    bool operator==(const Text &other) const = default;
};

// The e-mail address of a contact: "mailto:" and no white space, 1 to 1024 characters.
struct EmailAddress {
    std::string text;
    bool operator==(const EmailAddress &other) const = default;
};

// The definition `utc_time`: a time in UTC to the second, for example
// "2026-12-06T10:00:00Z".
struct UtcTime {
    std::string text;
    bool operator==(const UtcTime &other) const = default;
};

// ---- Texts in a language, the organization, the contacts ----

// A text with a language: md:OrganizationName, mdui:DisplayName and the others.
struct LocalizedText {
    Lang lang;
    Text text;
    bool operator==(const LocalizedText &other) const = default;
};

// The definition `localized_texts`: 1 to 32 texts.
using LocalizedTexts = Items<LocalizedText, 1, 32>;

// A URL with a language: md:OrganizationURL, mdui:InformationURL and the others.
struct LocalizedUrl {
    Lang lang;
    HttpUrl url;
    bool operator==(const LocalizedUrl &other) const = default;
};

// The definition `localized_urls`: 1 to 32 URLs.
using LocalizedUrls = Items<LocalizedUrl, 1, 32>;

// md:Organization.
struct Organization {
    LocalizedTexts names;
    LocalizedTexts display_names;
    LocalizedUrls urls;
    bool operator==(const Organization &other) const = default;
};

// The e-mail addresses and the telephone numbers of a contact: 1 to 8 each. Two equal items
// are refused (descriptor_checks.cpp).
using EmailAddresses = Items<EmailAddress, 1, 8>;
using TelephoneNumbers = Items<Text, 1, 8>;

// md:ContactPerson.
struct Contact {
    ContactType type = ContactType::TECHNICAL;
    std::optional<Text> company;
    std::optional<Text> given_name;
    std::optional<Text> sur_name;
    std::optional<EmailAddresses> email_addresses;
    std::optional<TelephoneNumbers> telephone_numbers;
    bool operator==(const Contact &other) const = default;
};

// The contacts of a descriptor: 1 to 32.
using Contacts = Items<Contact, 1, 32>;

// ---- Attributes ----

// The xsi:type of an attribute value: a type of XML Schema.
struct DescriptorXsiType {
    XsiNamespace namespace_uri = XsiNamespace::XML_SCHEMA;
    XsiType name = XsiType::STRING;
    bool operator==(const DescriptorXsiType &other) const = default;
};

// The text of an attribute value: 0 to 4096 characters, with no white space at the start
// or at the end.
struct AttributeValueText {
    std::string text;
    bool operator==(const AttributeValueText &other) const = default;
};

// A saml:AttributeValue with no xsi:type.
struct TextValue {
    static constexpr AttributeValueType type = AttributeValueType::TEXT;
    AttributeValueText text;
    bool operator==(const TextValue &other) const = default;
};

// A saml:AttributeValue with an xsi:type of XML Schema.
struct TypedTextValue {
    static constexpr AttributeValueType type = AttributeValueType::TYPED_TEXT;
    DescriptorXsiType xsi_type;
    AttributeValueText text;
    bool operator==(const TypedTextValue &other) const = default;
};

// A saml:AttributeValue.
using DescriptorAttributeValue = std::variant<TextValue, TypedTextValue>;
inline AttributeValueType type_of(const DescriptorAttributeValue &value) {
    return std::visit([](const auto &form) { return form.type; }, value);
}

// The definition `attribute_values`: 1 to 64 values.
using AttributeValues = Items<DescriptorAttributeValue, 1, 64>;

// A saml:Attribute of entity_attributes: it has values.
struct DescriptorAttribute {
    Text name;
    std::optional<Uri> name_format;
    std::optional<Text> friendly_name;
    AttributeValues values;
    bool operator==(const DescriptorAttribute &other) const = default;
};

// A saml:Attribute of `attributes` of an identity provider: the values are optional.
struct AttributeDeclaration {
    Text name;
    std::optional<Uri> name_format;
    std::optional<Text> friendly_name;
    std::optional<AttributeValues> values;
    bool operator==(const AttributeDeclaration &other) const = default;
};

// The entity attributes of a descriptor: 1 to 64.
using EntityAttributes = Items<DescriptorAttribute, 1, 64>;

// The `attributes` of an identity provider: 1 to 64.
using AttributeDeclarations = Items<AttributeDeclaration, 1, 64>;

// mdrpi:RegistrationInfo.
struct Registration {
    Uri authority;
    std::optional<UtcTime> instant;
    std::optional<LocalizedUrls> policies;
    bool operator==(const Registration &other) const = default;
};
