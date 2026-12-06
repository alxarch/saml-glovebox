// The descriptor of the local entity as typed data. SPECIFICATION.md, section 13.1, and
// descriptor.schema.json.
//
// The descriptor is the JSON form of one md:EntityDescriptor with one SAML 2.0 role. This
// header has its structs and no JSON type: src/json/descriptor.cpp makes them from the
// JSON text and the JSON text from them. The rules with a code (descriptor_rules.hpp) and
// the XML (descriptor_xml.hpp) take these structs.
//
// The rules of the model:
// - Each choice of the schema is a std::variant, with one struct for each form.
// - A list that the JSON can leave out is a std::vector: an empty vector is a member that
//   is not there, because the JSON has no empty list. An object that the JSON can leave
//   out is a std::optional.
// - No member has a default. A member that is not there means that the XML has no such
//   element or attribute.
// - The descriptor of today has one protocol, `saml`, so the model is the SAML form. A
//   second protocol makes the top level a std::variant.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "algorithms.hpp"
#include "profiles.hpp"
#include "words.hpp"

// The version of the descriptor that this executable reads and writes.
const int64_t DESCRIPTOR_VERSION = 1;

// A text with a language: md:OrganizationName, mdui:DisplayName and the others. `lang` is
// never empty.
struct LocalizedText {
    std::string lang;
    std::string text;
    bool operator==(const LocalizedText &other) const = default;
};

// A URL with a language: md:OrganizationURL, mdui:InformationURL and the others.
struct LocalizedUrl {
    std::string lang;
    std::string url;
    bool operator==(const LocalizedUrl &other) const = default;
};

// md:Organization.
struct Organization {
    std::vector<LocalizedText> names;
    std::vector<LocalizedText> display_names;
    std::vector<LocalizedUrl> urls;
    bool operator==(const Organization &other) const = default;
};

// md:ContactPerson. Each e-mail address is a mailto: URI.
struct Contact {
    ContactType type = ContactType::TECHNICAL;
    std::optional<std::string> company;
    std::optional<std::string> given_name;
    std::optional<std::string> sur_name;
    std::vector<std::string> email_addresses;
    std::vector<std::string> telephone_numbers;
    bool operator==(const Contact &other) const = default;
};

// A saml:AttributeValue with no xsi:type.
struct TextValue {
    std::string text;
    bool operator==(const TextValue &other) const = default;
};

// A saml:AttributeValue with an xsi:type of XML Schema.
struct TypedTextValue {
    XsiType xsi_type = XsiType::STRING;
    std::string text;
    bool operator==(const TypedTextValue &other) const = default;
};

// The tag of the JSON is `type`: "text" or "typed_text".
using DescriptorAttributeValue = std::variant<TextValue, TypedTextValue>;

// A saml:Attribute: an item of entity_attributes (values necessary), or of `attributes` of
// an identity provider (values not necessary).
struct DescriptorAttribute {
    std::string name;
    std::optional<std::string> name_format;
    std::optional<std::string> friendly_name;
    std::vector<DescriptorAttributeValue> values;
    bool operator==(const DescriptorAttribute &other) const = default;
};

// md:RequestedAttribute. The XML always has isRequired.
struct RequestedAttribute {
    std::string name;
    std::optional<std::string> name_format;
    std::optional<std::string> friendly_name;
    bool is_required = false;
    std::vector<DescriptorAttributeValue> values;
    bool operator==(const RequestedAttribute &other) const = default;
};

// md:AttributeConsumingService.
struct AttributeConsumingService {
    int64_t index = 0;
    std::vector<LocalizedText> names;
    std::vector<LocalizedText> descriptions;
    std::vector<RequestedAttribute> requested_attributes;
    bool operator==(const AttributeConsumingService &other) const = default;
};

// The md:AttributeConsumingService elements, and the index of the default one.
struct AttributeConsumingServices {
    int64_t default_index = 0;
    std::vector<AttributeConsumingService> services;
    bool operator==(const AttributeConsumingServices &other) const = default;
};

// md:AssertionConsumerService. The binding is always HTTP-POST.
struct AssertionConsumerService {
    int64_t index = 0;
    std::string location;
    bool operator==(const AssertionConsumerService &other) const = default;
};

// The md:AssertionConsumerService elements, and the index of the default one.
struct AssertionConsumerServices {
    int64_t default_index = 0;
    std::vector<AssertionConsumerService> endpoints;
    bool operator==(const AssertionConsumerServices &other) const = default;
};

// md:SingleSignOnService.
struct SingleSignOnService {
    Binding binding = Binding::POST;
    std::string location;
    bool operator==(const SingleSignOnService &other) const = default;
};

// md:SingleLogoutService.
struct SingleLogoutService {
    Binding binding = Binding::POST;
    std::string location;
    std::optional<std::string> response_location;
    bool operator==(const SingleLogoutService &other) const = default;
};

// idpdisc:DiscoveryResponse. The binding is always the one of the discovery protocol.
struct DiscoveryResponse {
    int64_t index = 0;
    std::string location;
    bool operator==(const DiscoveryResponse &other) const = default;
};

// The idpdisc:DiscoveryResponse elements, and the index of the default one.
struct DiscoveryResponses {
    int64_t default_index = 0;
    std::vector<DiscoveryResponse> endpoints;
    bool operator==(const DiscoveryResponses &other) const = default;
};

// A certificate in a file, PEM or DER. A relative path is relative to the directory of the
// descriptor file.
struct CertificateFile {
    std::string path;
    bool operator==(const CertificateFile &other) const = default;
};

// A certificate in the descriptor: the base64 text of its DER bytes, with no white space.
struct CertificateInline {
    std::string der_base64;
    bool operator==(const CertificateInline &other) const = default;
};

// The tag of the JSON is `source`: "file" or "inline".
using CertificateSource = std::variant<CertificateFile, CertificateInline>;

// An md:KeyDescriptor with use="signing".
struct SigningKey {
    CertificateSource certificate;
    bool operator==(const SigningKey &other) const = default;
};

// An md:KeyDescriptor with use="encryption". The md:EncryptionMethod elements: the
// algorithms for the data and for the key, each list with the preferred one first.
struct EncryptionKey {
    CertificateSource certificate;
    std::vector<EncryptionMethod> content_encryption_methods;
    std::vector<KeyTransportAlgorithm> key_transport_methods;
    bool operator==(const EncryptionKey &other) const = default;
};

// An md:KeyDescriptor with no use: the key is for signatures and for encryption.
struct SigningAndEncryptionKey {
    CertificateSource certificate;
    std::vector<EncryptionMethod> content_encryption_methods;
    std::vector<KeyTransportAlgorithm> key_transport_methods;
    bool operator==(const SigningAndEncryptionKey &other) const = default;
};

// The tag of the JSON is `use`: "signing", "encryption" or "signing_and_encryption".
using DescriptorKey = std::variant<SigningKey, EncryptionKey, SigningAndEncryptionKey>;

// mdui:Keywords. A keyword can have single spaces; the XML has '+' in their place.
struct Keywords {
    std::string lang;
    std::vector<std::string> words;
    bool operator==(const Keywords &other) const = default;
};

// mdui:Logo.
struct Logo {
    std::string url;
    int64_t width_pixels = 0;
    int64_t height_pixels = 0;
    std::optional<std::string> lang;
    bool operator==(const Logo &other) const = default;
};

// mdui:UIInfo. One list at least is there.
struct UiInfo {
    std::vector<LocalizedText> display_names;
    std::vector<LocalizedText> descriptions;
    std::vector<Keywords> keywords;
    std::vector<LocalizedUrl> information_urls;
    std::vector<LocalizedUrl> privacy_statement_urls;
    std::vector<Logo> logos;
    bool operator==(const UiInfo &other) const = default;
};

// mdui:DiscoHints. One list at least is there.
struct DiscoHints {
    std::vector<std::string> ip_hints;
    std::vector<std::string> domain_hints;
    std::vector<std::string> geolocation_hints;
    bool operator==(const DiscoHints &other) const = default;
};

// shibmd:Scope with regexp="false": the scope is this text.
struct LiteralScope {
    std::string value;
    bool operator==(const LiteralScope &other) const = default;
};

// shibmd:Scope with regexp="true": the scope is each text that the expression agrees with.
struct RegexpScope {
    std::string pattern;
    bool operator==(const RegexpScope &other) const = default;
};

// The tag of the JSON is `match`: "literal" or "regexp".
using Scope = std::variant<LiteralScope, RegexpScope>;

// The eIDAS facts of a service provider: eidas:NodeCountry in the role, and eidas:SPType
// in the entity. One of the two at least is there.
struct SpEidas {
    std::optional<std::string> node_country;
    std::optional<SpType> sp_type;
    bool operator==(const SpEidas &other) const = default;
};

// The eIDAS facts of an identity provider: eidas:NodeCountry in the role.
struct IdpEidas {
    std::string node_country;
    bool operator==(const IdpEidas &other) const = default;
};

// alg:SigningMethod. The sizes are in bits.
struct SigningMethodSupport {
    SignatureMethod method = SignatureMethod::RSA_SHA256;
    std::optional<int64_t> min_key_bits;
    std::optional<int64_t> max_key_bits;
    bool operator==(const SigningMethodSupport &other) const = default;
};

// alg:DigestMethod and alg:SigningMethod of the entity. One list at least is there.
struct AlgorithmSupport {
    std::vector<DigestMethod> digest_methods;
    std::vector<SigningMethodSupport> signing_methods;
    bool operator==(const AlgorithmSupport &other) const = default;
};

// mdrpi:RegistrationInfo. `instant` is UTC text, for example "2026-12-06T10:00:00Z".
struct Registration {
    std::string authority;
    std::optional<std::string> instant;
    std::vector<LocalizedUrl> policies;
    bool operator==(const Registration &other) const = default;
};

struct ExtensionElement;

// An extension element with no content.
struct EmptyContent {
    bool operator==(const EmptyContent &other) const = default;
};

// An extension element with text and no child element.
struct TextContent {
    std::string text;
    bool operator==(const TextContent &other) const = default;
};

// An extension element with child elements and no text.
struct ElementsContent {
    std::vector<ExtensionElement> elements;
    bool operator==(const ElementsContent &other) const = default;
};

// The tag of the JSON is `content`: "empty", "text" or "elements".
using ExtensionContent = std::variant<EmptyContent, TextContent, ElementsContent>;

// An element of md:Extensions that the descriptor has no member for. SPECIFICATION.md,
// section 13.1.4. The name of an attribute is its local name, or "{namespace}local".
struct ExtensionElement {
    std::string namespace_uri;
    std::string name;
    std::map<std::string, std::string> attributes;
    ExtensionContent content;
    bool operator==(const ExtensionElement &other) const = default;
};

// The members of a service provider.
struct SpRole {
    bool authn_requests_signed = false;
    bool want_assertions_signed = false;
    AssertionConsumerServices assertion_consumer_services;
    std::optional<AttributeConsumingServices> attribute_consuming_services;
    std::optional<DiscoveryResponses> discovery_responses;
    std::optional<SpEidas> eidas;
    bool operator==(const SpRole &other) const = default;
};

// The members of an identity provider.
struct IdpRole {
    bool want_authn_requests_signed = false;
    std::vector<SingleSignOnService> single_sign_on_services;
    std::vector<DescriptorAttribute> attributes;
    std::vector<Scope> scopes;
    std::optional<DiscoHints> disco_hints;
    std::optional<IdpEidas> eidas;
    bool operator==(const IdpRole &other) const = default;
};

// The tag of the JSON is `role`: "sp" or "idp".
using DescriptorRole = std::variant<SpRole, IdpRole>;

// The descriptor of the protocol saml. `document`, `version` and `protocol` of the JSON
// are not here: they have one value.
struct SamlDescriptor {
    // The profiles that the descriptor obeys, in the order of the settings: [web_sso],
    // [saml2int], [eidas] or [saml2int, eidas].
    std::vector<profiles::Profile> conforms_to;
    std::string entity_id;
    DescriptorRole role;
    std::vector<DescriptorKey> keys;
    std::vector<SingleLogoutService> single_logout_services;
    std::vector<std::string> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::vector<ExtensionElement> role_extensions;
    std::optional<Organization> organization;
    std::vector<Contact> contacts;
    std::optional<Registration> registration;
    std::vector<DescriptorAttribute> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::vector<ExtensionElement> entity_extensions;
    bool operator==(const SamlDescriptor &other) const = default;
};

// A rule that a descriptor breaks. `code` is the code of the rule: descriptor-JSON-02,
// descriptor-INDEX-01, or the ID of a profile rule such as eidas-MD-04. `pointer` is the
// place of the value as a JSON pointer ("" for the document). `message` is English text
// for the operator.
struct DescriptorProblem {
    std::string code;
    std::string pointer;
    std::string message;
    bool operator==(const DescriptorProblem &other) const = default;
};

// The error of a descriptor that cannot be read: json::decode_descriptor throws it.
struct DescriptorError {
    DescriptorProblem problem;
};

// The certificate source of a key, of each form.
const CertificateSource &key_certificate(const DescriptorKey &key);

// True for a key that signs: use "signing" or "signing_and_encryption".
bool key_signs(const DescriptorKey &key);

// True for a key that encrypts: use "encryption" or "signing_and_encryption".
bool key_encrypts(const DescriptorKey &key);

// The algorithms for the data of a key that encrypts. Nothing for a signing key.
std::vector<EncryptionMethod> key_content_encryption_methods(const DescriptorKey &key);

// The algorithms for the key of a key that encrypts. Nothing for a signing key.
std::vector<KeyTransportAlgorithm> key_transport_methods(const DescriptorKey &key);

// The role of the descriptor as a word of words.hpp.
Role descriptor_role(const SamlDescriptor &descriptor);
