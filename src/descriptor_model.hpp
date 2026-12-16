// The descriptor of the local entity as typed data. SPECIFICATION.md, section 13.1, and
// descriptor.schema.json.
//
// The descriptor is the JSON form of one md:EntityDescriptor with one SAML 2.0 role. This
// header has its structs and no JSON type: src/json/descriptor.cpp makes them from the
// JSON text and the JSON text from them. The rules with a code (descriptor_rules.hpp) and
// the XML (descriptor_xml.hpp) take these structs.
//
// The rules of the model:
// - Each definition of the schema is a struct, with its members in the order of the
//   schema. A member that the JSON can leave out is a std::optional: a member that is not
//   there means that the XML has no such element or attribute. No member has a default.
// - Each choice of the schema (a union) has a tag: an `enum class` with one value for each
//   form. Each form is a struct with its tag as a constant, with the name of the JSON
//   member (`static constexpr KeyUse use = KeyUse::SIGNING;`). The struct has no variable
//   for the tag: its type tells which form it is. The union is a std::variant of its forms.
// - Each union has one tag function, directly below it: NAME_of(value). It is the one place
//   where std::visit, a lambda and `auto` are used: std::visit calls the function in the
//   brackets with the form that the value has. All other code selects a form with a
//   `switch` on the tag function, a `case Form::tag` for each form and no `default`; in the
//   `case`, std::get<Form> gives the form. The compiler stops if a form has no `case`.
// - A union with a different set of forms has its own tag enum (ExtensionLeafContent).
// - A value whose definition has a pattern, a length or a range is a struct with one field
//   (EntityId, HttpUrl). A list whose definition has minItems or maxItems is an alias of an
//   Items with its limits (items.hpp): `using Contacts = Items<Contact, 1, 32>;`, and the
//   member `std::optional<Contacts> contacts;`. These types have no check: src/json refuses
//   a JSON value that does not have the form, when it reads it.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "algorithms.hpp"
#include "items.hpp"
#include "profiles/profiles.hpp"
#include "words.hpp"

// The version of the descriptor that this executable reads and writes.
const int64_t DESCRIPTOR_VERSION = 1;

// ---- The tags of the unions ----

// The tag `protocol` of the descriptor.
enum class Protocol {
    SAML,
};

// The tag `use` of a key. SIGNING_AND_ENCRYPTION is an md:KeyDescriptor with no use.
enum class KeyUse {
    SIGNING,
    ENCRYPTION,
    SIGNING_AND_ENCRYPTION,
};

// The tag `source` of a certificate.
enum class CertificateSource {
    FILE,
    INLINE,
};

// The tag `match` of a scope.
enum class ScopeMatch {
    LITERAL,
    REGEXP,
};

// The tag `type` of an attribute value.
enum class AttributeValueType {
    TEXT,
    TYPED_TEXT,
};

// The tag `content` of an extension element of the levels 1 to 3.
enum class ExtensionContent {
    EMPTY,
    TEXT,
    ELEMENTS,
};

// The tag `content` of an extension element of the level 4. That level has no form with
// child elements, so a switch on it has no case that cannot occur.
enum class ExtensionLeafContent {
    EMPTY,
    TEXT,
};

// ---- Fixed words that are not tags: each is an enum with one value ----

// The binding of an assertion consumer service: always HTTP-POST.
enum class AssertionConsumerBinding {
    POST,
};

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

// The definition `index`: a number from 0 to 65535 (xs:unsignedShort).
struct EndpointIndex {
    int64_t number = 0;
    bool operator==(const EndpointIndex &other) const = default;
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

// md:RequestedAttribute. The XML always has isRequired.
struct RequestedAttribute {
    Text name;
    std::optional<Uri> name_format;
    std::optional<Text> friendly_name;
    bool is_required = false;
    std::optional<AttributeValues> values;
    bool operator==(const RequestedAttribute &other) const = default;
};

// The md:RequestedAttribute elements of a service: 1 to 64.
using RequestedAttributes = Items<RequestedAttribute, 1, 64>;

// ---- Endpoints ----

// md:AttributeConsumingService.
struct AttributeConsumingService {
    EndpointIndex index;
    LocalizedTexts names;
    std::optional<LocalizedTexts> descriptions;
    RequestedAttributes requested_attributes;
    bool operator==(const AttributeConsumingService &other) const = default;
};

// The md:AttributeConsumingService elements: 1 to 64.
using AttributeConsumingServiceList = Items<AttributeConsumingService, 1, 64>;

// The md:AttributeConsumingService elements, and the index of the default one.
struct AttributeConsumingServices {
    EndpointIndex default_index;
    AttributeConsumingServiceList services;
    bool operator==(const AttributeConsumingServices &other) const = default;
};

// md:AssertionConsumerService.
struct AssertionConsumerService {
    EndpointIndex index;
    AssertionConsumerBinding binding = AssertionConsumerBinding::POST;
    HttpUrl location;
    bool operator==(const AssertionConsumerService &other) const = default;
};

// The md:AssertionConsumerService elements: 1 to 64.
using AssertionConsumerServiceList = Items<AssertionConsumerService, 1, 64>;

// The md:AssertionConsumerService elements, and the index of the default one.
struct AssertionConsumerServices {
    EndpointIndex default_index;
    AssertionConsumerServiceList endpoints;
    bool operator==(const AssertionConsumerServices &other) const = default;
};

// md:SingleSignOnService.
struct SingleSignOnService {
    Binding binding = Binding::POST;
    HttpUrl location;
    bool operator==(const SingleSignOnService &other) const = default;
};

// The md:SingleSignOnService elements of an identity provider: 1 to 16.
using SingleSignOnServices = Items<SingleSignOnService, 1, 16>;

// md:SingleLogoutService.
struct SingleLogoutService {
    Binding binding = Binding::POST;
    HttpUrl location;
    std::optional<HttpUrl> response_location;
    bool operator==(const SingleLogoutService &other) const = default;
};

// The md:SingleLogoutService elements of a role: 1 to 16.
using SingleLogoutServices = Items<SingleLogoutService, 1, 16>;

// The md:NameIDFormat elements of a role: 1 to 16 URIs. Two equal items are refused
// (descriptor_checks.cpp).
using NameIdFormats = Items<Uri, 1, 16>;

// idpdisc:DiscoveryResponse. The binding is always the one of the discovery protocol.
struct DiscoveryResponse {
    EndpointIndex index;
    HttpUrl location;
    bool operator==(const DiscoveryResponse &other) const = default;
};

// The idpdisc:DiscoveryResponse elements: 1 to 64.
using DiscoveryResponseList = Items<DiscoveryResponse, 1, 64>;

// The idpdisc:DiscoveryResponse elements, and the index of the default one.
struct DiscoveryResponses {
    EndpointIndex default_index;
    DiscoveryResponseList endpoints;
    bool operator==(const DiscoveryResponses &other) const = default;
};

// ---- Keys ----

// The path of a certificate file: 1 to 4096 characters, with no white space at the start
// or at the end.
struct CertificatePath {
    std::string text;
    bool operator==(const CertificatePath &other) const = default;
};

// The base64 text of the DER bytes of a certificate, with no white space: 1 to 16384
// characters.
struct DerBase64 {
    std::string text;
    bool operator==(const DerBase64 &other) const = default;
};

// A certificate in a file, PEM or DER. A relative path is relative to the directory of the
// descriptor file.
struct CertificateFile {
    static constexpr CertificateSource source = CertificateSource::FILE;
    CertificatePath path;
    bool operator==(const CertificateFile &other) const = default;
};

// A certificate in the descriptor.
struct CertificateInline {
    static constexpr CertificateSource source = CertificateSource::INLINE;
    DerBase64 der_base64;
    bool operator==(const CertificateInline &other) const = default;
};

// The certificate of a key.
using DescriptorCertificate = std::variant<CertificateFile, CertificateInline>;
inline CertificateSource source_of(const DescriptorCertificate &certificate) {
    return std::visit([](const auto &form) { return form.source; }, certificate);
}

// The md:EncryptionMethod elements of a key for the data, and for the key: 1 to 8 each,
// with the preferred one first. Two equal items are refused (descriptor_checks.cpp).
using ContentEncryptionMethods = Items<EncryptionMethod, 1, 8>;
using KeyTransportMethods = Items<KeyTransportAlgorithm, 1, 8>;

// An md:KeyDescriptor with use="signing".
struct SigningKey {
    static constexpr KeyUse use = KeyUse::SIGNING;
    DescriptorCertificate certificate;
    bool operator==(const SigningKey &other) const = default;
};

// An md:KeyDescriptor with use="encryption", with its md:EncryptionMethod elements.
struct EncryptionKey {
    static constexpr KeyUse use = KeyUse::ENCRYPTION;
    DescriptorCertificate certificate;
    std::optional<ContentEncryptionMethods> content_encryption_methods;
    std::optional<KeyTransportMethods> key_transport_methods;
    bool operator==(const EncryptionKey &other) const = default;
};

// An md:KeyDescriptor with no use: the key is for signatures and for encryption.
struct SigningAndEncryptionKey {
    static constexpr KeyUse use = KeyUse::SIGNING_AND_ENCRYPTION;
    DescriptorCertificate certificate;
    std::optional<ContentEncryptionMethods> content_encryption_methods;
    std::optional<KeyTransportMethods> key_transport_methods;
    bool operator==(const SigningAndEncryptionKey &other) const = default;
};

// An md:KeyDescriptor.
using DescriptorKey = std::variant<SigningKey, EncryptionKey, SigningAndEncryptionKey>;
inline KeyUse use_of(const DescriptorKey &key) {
    return std::visit([](const auto &form) { return form.use; }, key);
}

// The definition `keys`: 1 to 8 keys.
using DescriptorKeys = Items<DescriptorKey, 1, 8>;

// ---- Information for a user interface and for discovery ----

// The URL of a logo: an http or https URL, or a data URL of a PNG, JPEG, GIF or WebP image,
// 1 to 65536 characters.
struct LogoUrl {
    std::string text;
    bool operator==(const LogoUrl &other) const = default;
};

// The width or the height of a logo: 1 to 100000 pixels.
struct Pixels {
    int64_t number = 0;
    bool operator==(const Pixels &other) const = default;
};

// mdui:Logo.
struct Logo {
    LogoUrl url;
    Pixels width_pixels;
    Pixels height_pixels;
    std::optional<Lang> lang;
    bool operator==(const Logo &other) const = default;
};

// A keyword of mdui:Keywords: 1 to 256 characters, parts with no white space and no '+',
// with one space between two parts. The XML has '+' in place of each space.
struct Keyword {
    std::string text;
    bool operator==(const Keyword &other) const = default;
};

// The keywords of one language: 1 to 64, with no two equal (descriptor_checks.cpp).
using KeywordTexts = Items<Keyword, 1, 64>;

// mdui:Keywords.
struct Keywords {
    Lang lang;
    KeywordTexts words;
    bool operator==(const Keywords &other) const = default;
};

// The mdui:Keywords elements: 1 to 32.
using KeywordLists = Items<Keywords, 1, 32>;

// The mdui:Logo elements: 1 to 16.
using Logos = Items<Logo, 1, 16>;

// mdui:UIInfo. One list at least is there.
struct UiInfo {
    std::optional<LocalizedTexts> display_names;
    std::optional<LocalizedTexts> descriptions;
    std::optional<KeywordLists> keywords;
    std::optional<LocalizedUrls> information_urls;
    std::optional<LocalizedUrls> privacy_statement_urls;
    std::optional<Logos> logos;
    bool operator==(const UiInfo &other) const = default;
};

// An mdui:IPHint: no white space, 1 to 64 characters.
struct IpHint {
    std::string text;
    bool operator==(const IpHint &other) const = default;
};

// An mdui:DomainHint: no white space, 1 to 255 characters.
struct DomainHint {
    std::string text;
    bool operator==(const DomainHint &other) const = default;
};

// An mdui:GeolocationHint: an absolute URI of 1 to 255 characters.
struct GeolocationHint {
    std::string text;
    bool operator==(const GeolocationHint &other) const = default;
};

// The hints of each kind: 1 to 64, with no two equal (descriptor_checks.cpp).
using IpHints = Items<IpHint, 1, 64>;
using DomainHints = Items<DomainHint, 1, 64>;
using GeolocationHints = Items<GeolocationHint, 1, 64>;

// mdui:DiscoHints. One list at least is there.
struct DiscoHints {
    std::optional<IpHints> ip_hints;
    std::optional<DomainHints> domain_hints;
    std::optional<GeolocationHints> geolocation_hints;
    bool operator==(const DiscoHints &other) const = default;
};

// ---- Scopes ----

// The text of a literal scope: no white space, 1 to 255 characters.
struct ScopeText {
    std::string text;
    bool operator==(const ScopeText &other) const = default;
};

// The regular expression of a scope: no white space, 1 to 1024 characters.
struct ScopeRegexp {
    std::string text;
    bool operator==(const ScopeRegexp &other) const = default;
};

// shibmd:Scope with regexp="false": the scope is this text.
struct LiteralScope {
    static constexpr ScopeMatch match = ScopeMatch::LITERAL;
    ScopeText value;
    bool operator==(const LiteralScope &other) const = default;
};

// shibmd:Scope with regexp="true": the scope is each text that the expression agrees with.
struct RegexpScope {
    static constexpr ScopeMatch match = ScopeMatch::REGEXP;
    ScopeRegexp pattern;
    bool operator==(const RegexpScope &other) const = default;
};

// A shibmd:Scope.
using Scope = std::variant<LiteralScope, RegexpScope>;
inline ScopeMatch match_of(const Scope &scope) {
    return std::visit([](const auto &form) { return form.match; }, scope);
}

// The scopes of an identity provider: 1 to 64. Two equal scopes are refused
// (descriptor_checks.cpp).
using Scopes = Items<Scope, 1, 64>;

// ---- eIDAS, algorithms, registration ----

// eidas:NodeCountry: an ISO 3166-1 alpha-2 code, two capital letters.
struct NodeCountry {
    std::string text;
    bool operator==(const NodeCountry &other) const = default;
};

// The eIDAS facts of a service provider: eidas:NodeCountry in the role, and eidas:SPType
// in the entity. One of the two at least is there.
struct SpEidas {
    std::optional<NodeCountry> node_country;
    std::optional<SpType> sp_type;
    bool operator==(const SpEidas &other) const = default;
};

// The eIDAS facts of an identity provider: eidas:NodeCountry in the role.
struct IdpEidas {
    NodeCountry node_country;
    bool operator==(const IdpEidas &other) const = default;
};

// The size of a key in bits: 256 to 16384.
struct KeyBits {
    int64_t number = 0;
    bool operator==(const KeyBits &other) const = default;
};

// alg:SigningMethod.
struct SigningMethodSupport {
    SignatureMethod method = SignatureMethod::RSA_SHA256;
    std::optional<KeyBits> min_key_bits;
    std::optional<KeyBits> max_key_bits;
    bool operator==(const SigningMethodSupport &other) const = default;
};

// The alg:DigestMethod elements: 1 to 8, with no two equal (descriptor_checks.cpp).
using DigestMethods = Items<DigestMethod, 1, 8>;

// The alg:SigningMethod elements: 1 to 16.
using SigningMethods = Items<SigningMethodSupport, 1, 16>;

// alg:DigestMethod and alg:SigningMethod of the entity. One list at least is there.
struct AlgorithmSupport {
    std::optional<DigestMethods> digest_methods;
    std::optional<SigningMethods> signing_methods;
    bool operator==(const AlgorithmSupport &other) const = default;
};

// mdrpi:RegistrationInfo.
struct Registration {
    Uri authority;
    std::optional<UtcTime> instant;
    std::optional<LocalizedUrls> policies;
    bool operator==(const Registration &other) const = default;
};

// ---- The extension element with no type: four levels ----
//
// An element of md:Extensions that the descriptor has no member for. SPECIFICATION.md,
// section 13.1.4. The schema has one definition for each of the four levels, and the model
// has one union for each level: ExtensionElement1 is the level of the list, and
// ExtensionElement4 is the deepest level.

// The namespace of an extension element: an absolute URI of 1 to 2048 characters, and not a
// reserved namespace (descriptor_checks.cpp).
struct ExtensionNamespace {
    std::string text;
    bool operator==(const ExtensionNamespace &other) const = default;
};

// The local name of an extension element: [A-Za-z_][A-Za-z0-9._-]*, 1 to 256 characters.
struct ExtensionLocalName {
    std::string text;
    bool operator==(const ExtensionLocalName &other) const = default;
};

// The value of an attribute of an extension element: 0 to 4096 characters with no refused
// control character, and not the form of a QName with a prefix of the XML writer
// (descriptor_checks.cpp).
struct ExtensionValue {
    std::string text;
    bool operator==(const ExtensionValue &other) const = default;
};

// The text of an extension element: as an ExtensionValue, with 1 character at least.
struct ExtensionTextValue {
    std::string text;
    bool operator==(const ExtensionTextValue &other) const = default;
};

// The attributes of an extension element: the name of an attribute, its local name or
// "{namespace}local", and its value. 1 to 16 attributes, each name of its form
// (descriptor_checks.cpp).
using ExtensionAttributes = std::map<std::string, ExtensionValue>;

// An extension element of the levels 1 to 3 with no content.
struct ExtensionEmpty {
    static constexpr ExtensionContent content = ExtensionContent::EMPTY;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    bool operator==(const ExtensionEmpty &other) const = default;
};

// An extension element of the levels 1 to 3 with text and no child element.
struct ExtensionText {
    static constexpr ExtensionContent content = ExtensionContent::TEXT;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionTextValue text;
    bool operator==(const ExtensionText &other) const = default;
};

// An extension element of the level 4 with no content.
struct ExtensionLeafEmpty {
    static constexpr ExtensionLeafContent content = ExtensionLeafContent::EMPTY;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    bool operator==(const ExtensionLeafEmpty &other) const = default;
};

// An extension element of the level 4 with text.
struct ExtensionLeafText {
    static constexpr ExtensionLeafContent content = ExtensionLeafContent::TEXT;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionTextValue text;
    bool operator==(const ExtensionLeafText &other) const = default;
};

// An extension element of the level 4.
using ExtensionElement4 = std::variant<ExtensionLeafEmpty, ExtensionLeafText>;
inline ExtensionLeafContent content_of_4(const ExtensionElement4 &element) {
    return std::visit([](const auto &form) { return form.content; }, element);
}

// The extension elements of the level 4 in a parent element: 1 to 32.
using ExtensionList4 = Items<ExtensionElement4, 1, 32>;

// An extension element of the level 3 with child elements of the level 4.
struct ExtensionElements3 {
    static constexpr ExtensionContent content = ExtensionContent::ELEMENTS;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionList4 elements;
    bool operator==(const ExtensionElements3 &other) const = default;
};

// An extension element of the level 3.
using ExtensionElement3 = std::variant<ExtensionEmpty, ExtensionText, ExtensionElements3>;
inline ExtensionContent content_of_3(const ExtensionElement3 &element) {
    return std::visit([](const auto &form) { return form.content; }, element);
}

// The extension elements of the level 3 in a parent element: 1 to 32.
using ExtensionList3 = Items<ExtensionElement3, 1, 32>;

// An extension element of the level 2 with child elements of the level 3.
struct ExtensionElements2 {
    static constexpr ExtensionContent content = ExtensionContent::ELEMENTS;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionList3 elements;
    bool operator==(const ExtensionElements2 &other) const = default;
};

// An extension element of the level 2.
using ExtensionElement2 = std::variant<ExtensionEmpty, ExtensionText, ExtensionElements2>;
inline ExtensionContent content_of_2(const ExtensionElement2 &element) {
    return std::visit([](const auto &form) { return form.content; }, element);
}

// The extension elements of the level 2 in a parent element: 1 to 32.
using ExtensionList2 = Items<ExtensionElement2, 1, 32>;

// An extension element of the level 1 with child elements of the level 2.
struct ExtensionElements1 {
    static constexpr ExtensionContent content = ExtensionContent::ELEMENTS;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionList2 elements;
    bool operator==(const ExtensionElements1 &other) const = default;
};

// An extension element of the level 1: an item of role_extensions or entity_extensions.
using ExtensionElement1 = std::variant<ExtensionEmpty, ExtensionText, ExtensionElements1>;
inline ExtensionContent content_of_1(const ExtensionElement1 &element) {
    return std::visit([](const auto &form) { return form.content; }, element);
}

// The definition `extensions`: 1 to 32 extension elements of the level 1.
using ExtensionList1 = Items<ExtensionElement1, 1, 32>;

// ---- The descriptor ----

// The SAML descriptor of a service provider.
struct SpDescriptor {
    static constexpr Role role = Role::SP;
    // The profiles that the descriptor obeys, in the order of the settings: [web_sso],
    // [saml2int], [eidas] or [saml2int, eidas].
    std::vector<profiles::Profile> conforms_to;
    EntityId entity_id;
    bool authn_requests_signed = false;
    bool want_assertions_signed = false;
    // The definition `keys`: 1 to 8 keys.
    DescriptorKeys keys;
    AssertionConsumerServices assertion_consumer_services;
    std::optional<SingleLogoutServices> single_logout_services;
    std::optional<NameIdFormats> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<AttributeConsumingServices> attribute_consuming_services;
    std::optional<DiscoveryResponses> discovery_responses;
    std::optional<SpEidas> eidas;
    std::optional<ExtensionList1> role_extensions;
    std::optional<Organization> organization;
    std::optional<Contacts> contacts;
    std::optional<Registration> registration;
    std::optional<EntityAttributes> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<ExtensionList1> entity_extensions;
    bool operator==(const SpDescriptor &other) const = default;
};

// The SAML descriptor of an identity provider.
struct IdpDescriptor {
    static constexpr Role role = Role::IDP;
    // The profiles that the descriptor obeys, as for SpDescriptor.
    std::vector<profiles::Profile> conforms_to;
    EntityId entity_id;
    bool want_authn_requests_signed = false;
    // The definition `keys`: 1 to 8 keys.
    DescriptorKeys keys;
    SingleSignOnServices single_sign_on_services;
    std::optional<SingleLogoutServices> single_logout_services;
    std::optional<NameIdFormats> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<AttributeDeclarations> attributes;
    std::optional<Scopes> scopes;
    std::optional<DiscoHints> disco_hints;
    std::optional<IdpEidas> eidas;
    std::optional<ExtensionList1> role_extensions;
    std::optional<Organization> organization;
    std::optional<Contacts> contacts;
    std::optional<Registration> registration;
    std::optional<EntityAttributes> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<ExtensionList1> entity_extensions;
    bool operator==(const IdpDescriptor &other) const = default;
};

// The SAML descriptor of one role.
using SamlForm = std::variant<SpDescriptor, IdpDescriptor>;
inline Role role_of(const SamlForm &form) {
    return std::visit([](const auto &alternative) { return alternative.role; }, form);
}

// A descriptor with the protocol saml. In JSON the members of `form` are the members of
// the document: the JSON has no member `form`.
struct SamlDescriptor {
    static constexpr Protocol protocol = Protocol::SAML;
    SamlForm form;
    bool operator==(const SamlDescriptor &other) const = default;
};

// A descriptor: one form for each protocol.
using Descriptor = std::variant<SamlDescriptor>;
inline Protocol protocol_of(const Descriptor &descriptor) {
    return std::visit([](const auto &alternative) { return alternative.protocol; }, descriptor);
}

// ---- Problems ----

// A rule that a descriptor breaks. `code` is the code of the rule: descriptor-JSON-02,
// descriptor-INDEX-01, or the ID of a profile rule such as eidas-MD-04. `pointer` is the
// place of the value as a JSON pointer ("" for the document). `message` is English text
// for the operator.
struct DescriptorProblem {
    std::string code;
    std::string pointer;
    std::string message;
    // The code of the rule before the reader wrapped the problem as descriptor-XML-16.
    // For an error of the XML reader it is not there.
    std::optional<std::string> origin_code = std::nullopt;
    // The place of an error of the XML reader: the names of the elements from the root,
    // each with its namespace. Not there for a problem of the JSON or the model.
    std::optional<std::string> xml_path = std::nullopt;
    bool operator==(const DescriptorProblem &other) const = default;
};

// The error of a descriptor that cannot be read: json::decode_descriptor throws it.
struct DescriptorError {
    DescriptorProblem problem;
};

// ---- The members that the two SAML forms have ----
//
// Each function gives the member of the form that `form` has.

const std::vector<profiles::Profile> &conforms_to_of(const SamlForm &form);
const std::string &entity_id_of(const SamlForm &form);
const std::vector<DescriptorKey> &keys_of(const SamlForm &form);
const std::optional<SingleLogoutServices> &single_logout_services_of(const SamlForm &form);
const std::optional<NameIdFormats> &name_id_formats_of(const SamlForm &form);
const std::optional<UiInfo> &ui_info_of(const SamlForm &form);
const std::optional<ExtensionList1> &role_extensions_of(const SamlForm &form);
const std::optional<Organization> &organization_of(const SamlForm &form);
const std::optional<Contacts> &contacts_of(const SamlForm &form);
const std::optional<Registration> &registration_of(const SamlForm &form);
const std::optional<EntityAttributes> &entity_attributes_of(const SamlForm &form);
const std::optional<AlgorithmSupport> &algorithm_support_of(const SamlForm &form);
const std::optional<ExtensionList1> &entity_extensions_of(const SamlForm &form);

// ---- Keys ----

// The certificate of a key, of each form.
const DescriptorCertificate &key_certificate(const DescriptorKey &key);

// True for a key that signs: use "signing" or "signing_and_encryption".
bool key_signs(const DescriptorKey &key);

// True for a key that encrypts: use "encryption" or "signing_and_encryption".
bool key_encrypts(const DescriptorKey &key);

// The algorithms for the data of a key that encrypts. Nothing for a signing key, and for a
// key with no list.
std::vector<EncryptionMethod> key_content_encryption_methods(const DescriptorKey &key);

// The algorithms for the key of a key that encrypts. Nothing for a signing key, and for a
// key with no list.
std::vector<KeyTransportAlgorithm> key_transport_methods(const DescriptorKey &key);
