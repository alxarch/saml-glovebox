// The data of the interface as plain structs: the parameters and the result of each
// method, and the shapes of SAML data. openrpc.json describes the same data as JSON, and
// SPECIFICATION.md, section 7, has the rules.
//
// The methods use only these structs. json/decode.cpp makes the parameter structs from the
// JSON of a request, and json/encode.cpp makes the JSON of a response from the result
// structs: no other file of the methods has JSON in it.
//
// A member of the type std::optional is a member that the JSON does not always have.
#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "algorithms.hpp"
#include "descriptor.hpp"
#include "replay.hpp"
#include "xml/forward.hpp"
#include "xml_shape.hpp"

// A message after verification (verify.hpp).
struct VerifiedMessage;
struct ContentPolicy;

// ---- Shapes of SAML data that a result and a request can have ----

// The shape `NameId`: a saml:NameID.
struct NameId {
    std::string value;
    std::optional<std::string> format;
    std::optional<std::string> name_qualifier;
    std::optional<std::string> sp_name_qualifier;
    std::optional<std::string> sp_provided_id;

    // The content of a verified saml:NameID element. Throws a Refusal if the element breaks a
    // rule of SPECIFICATION.md, section 7.
    static NameId from_element(xml::Node element);
};

// The type of an attribute value: the namespace and the name that xsi:type has.
struct TypeName {
    std::string namespace_uri;
    std::string name;
};

// One saml:AttributeValue, as a sum type. Exactly one alternative is present.
struct AttributeText {
    std::string text;
};

struct AttributeNil {};

struct AttributeTyped {
    TypeName type;
    std::string text;
};

struct AttributeNameId {
    NameId name_id;
};

struct AttributeElement {
    // The saml:AttributeValue element itself, with its content.
    CallerElement element;
};

using AttributeValue =
    std::variant<AttributeText, AttributeNil, AttributeTyped, AttributeNameId, AttributeElement>;

// The content of a verified saml:AttributeValue element of `message`.
AttributeValue attribute_value_from_element(const VerifiedMessage &message, xml::Node element);

// The shape `Attribute`: a saml:Attribute.
struct Attribute {
    std::string name;
    std::optional<std::string> name_format;
    std::optional<std::string> friendly_name;
    std::vector<AttributeValue> values;

    // The content of a verified saml:Attribute element. Throws a Refusal if it has no Name.
    static Attribute from_element(const VerifiedMessage &message, xml::Node element);
};

// The shape `Status`: a samlp:Status.
struct Status {
    std::string code;
    // The status codes that are in the first one, from the outer one to the inner one.
    std::vector<std::string> sub_codes;
    std::optional<std::string> message;
    // The content of samlp:StatusDetail. Nothing if the status has no such element.
    std::optional<std::vector<CallerElement>> detail;

    // The content of a samlp:Status element.
    static Status from_element(xml::Node element);
};

struct AuthnContext {
    std::optional<std::string> class_ref;
    std::optional<std::string> decl_ref;
    std::vector<std::string> authenticating_authorities;

    // The content of a verified saml:AuthnContext element. Throws a Refusal if the element breaks a
    // rule of SPECIFICATION.md, section 7.
    static AuthnContext from_element(xml::Node element);
};

struct SubjectLocality {
    std::optional<std::string> address;
    std::optional<std::string> dns_name;

    // The content of a verified saml:SubjectLocality element. Throws a Refusal if the element
    // breaks a rule of SPECIFICATION.md, section 7.
    static SubjectLocality from_element(xml::Node element);
};

struct ProxyRestriction {
    std::optional<int64_t> count;
    std::vector<std::string> audiences;

    // The content of a verified saml:ProxyRestriction element. Throws a Refusal if the element
    // breaks a rule of SPECIFICATION.md, section 7.
    static ProxyRestriction from_element(xml::Node element);
};

struct NameIdPolicy {
    std::optional<std::string> format;
    std::optional<std::string> sp_name_qualifier;
    std::optional<bool> allow_create;

    // The content of a verified samlp:NameIDPolicy element. Throws a Refusal if the element breaks
    // a rule of SPECIFICATION.md, section 7.
    static NameIdPolicy from_element(xml::Node element);
};

struct RequestedAuthnContext {
    // "exact", "minimum", "maximum" or "better".
    // Nothing: the request names no comparison.
    std::optional<Comparison> comparison;
    std::vector<std::string> class_refs;
    std::vector<std::string> decl_refs;

    // The content of a verified samlp:RequestedAuthnContext element. Throws a Refusal if the
    // element breaks a rule of SPECIFICATION.md, section 7.
    static RequestedAuthnContext from_element(xml::Node element);
};

struct IdpEntry {
    std::string provider_id;
    std::optional<std::string> name;
    std::optional<std::string> loc;
};

struct Scoping {
    std::optional<int64_t> proxy_count;
    std::vector<IdpEntry> idp_list;
    std::vector<std::string> requester_ids;

    // The content of a verified samlp:Scoping element. Throws a Refusal if the element breaks a
    // rule of SPECIFICATION.md, section 7.
    static Scoping from_element(xml::Node element);
};

// One eidas:RequestedAttribute of a request. The process writes NameFormat uri and omits
// the optional FriendlyName and AttributeValue elements.
struct EidasRequestedAttribute {
    std::string name;
    bool is_required = false;
};

// The eIDAS extension of a request. The process builds eidas:SPType and
// eidas:RequestedAttributes from it.
struct EidasRequest {
    // Nothing: the value comes from the SP metadata. If the metadata has none and this is
    // nothing, the request is refused.
    std::optional<SpType> sp_type;
    std::vector<EidasRequestedAttribute> requested_attributes;
};

// The content of an AuthnRequest. authn_request.create gets it as `options`; the decode
// methods use its fields for the common facts of the result.
struct AuthnRequestDetails {
    std::optional<bool> force_authn;
    std::optional<bool> is_passive;
    std::optional<std::string> provider_name;
    std::optional<int64_t> assertion_consumer_service_index;
    std::optional<int64_t> attribute_consuming_service_index;
    std::optional<NameIdPolicy> name_id_policy;
    std::optional<RequestedAuthnContext> requested_authn_context;
    std::optional<Scoping> scoping;
    std::optional<NameId> subject_name_id;

    // Only in a verified request.
    std::optional<std::string> protocol_binding;
    std::optional<std::string> assertion_consumer_service_url;

    // Only in the options of authn_request.create: the content of samlp:Extensions.
    std::vector<CallerElement> extensions;
    // Only in the options of authn_request.create: the eIDAS extension of the request.
    std::optional<EidasRequest> eidas;

    // The content of a verified samlp:AuthnRequest element.
    static AuthnRequestDetails from_element(const VerifiedMessage &message, xml::Node root);
};

// The fields of an AuthnRequest that a caller can use, in a request with a verified
// signature and in one with no signature. It deliberately has no identity field: the
// subject name ID is in SignedAuthnRequest only.
struct AuthnRequestFacts {
    // The requester: the entity of the metadata file that the process used.
    std::string issuer;
    std::optional<std::string> id;
    std::optional<std::string> issue_instant;
    std::optional<std::string> destination;
    std::optional<std::vector<CallerElement>> extensions;
    // RelayState of the redirect binding.
    std::optional<std::string> relay_state;
    std::optional<bool> force_authn;
    std::optional<bool> is_passive;
    std::optional<std::string> provider_name;
    std::optional<int64_t> assertion_consumer_service_index;
    std::optional<int64_t> attribute_consuming_service_index;
    std::optional<NameIdPolicy> name_id_policy;
    std::optional<RequestedAuthnContext> requested_authn_context;
    std::optional<Scoping> scoping;
    std::optional<std::string> protocol_binding;
    std::optional<std::string> assertion_consumer_service_url;
};

// An AuthnRequest whose root or query string has a verified signature. Only this shape
// can carry the identity constraint of the request.
struct SignedAuthnRequest {
    AuthnRequestFacts facts;
    // The NameID of a Subject in the request. It is a constraint from the requester, not
    // the identity of the user.
    std::optional<NameId> subject_name_id;
};

// An AuthnRequest with no verified signature: the usual case. It has only the facts that
// a caller can safely use; it has no identity field.
struct UnsignedAuthnRequest {
    AuthnRequestFacts facts;
};

// ---- A verified assertion ----

struct SubjectConfirmation {
    std::string method;
    std::optional<std::string> recipient;
    std::optional<std::string> not_on_or_after;
    std::optional<std::string> not_before;
    std::optional<std::string> in_response_to;
    std::optional<std::string> address;
};

struct Subject {
    // Nothing if the subject has no name ID, or an encrypted one that stays encrypted.
    std::optional<NameId> name_id;
    // The bearer confirmation that passed the checks. Nothing for an assertion that the
    // checks did not examine: in the advice, or with no signature.
    std::optional<SubjectConfirmation> confirmation;

    // The content of a verified saml:Subject element. `passed_confirmation` is the
    // confirmation that passed the checks, if there is one. Adds 1 to `not_decrypted` for an
    // encrypted name ID that stays encrypted. Throws a Refusal for two identifiers.
    static Subject from_element(const VerifiedMessage &message, xml::Node element,
                                std::optional<xml::Node> passed_confirmation,
                                int64_t &not_decrypted);
};

struct Conditions {
    std::optional<std::string> not_before;
    std::optional<std::string> not_on_or_after;
    // One list of entity IDs for each saml:AudienceRestriction.
    std::vector<std::vector<std::string>> audiences;
    bool one_time_use = false;
    std::optional<ProxyRestriction> proxy_restriction;

    // The content of a verified saml:Conditions element.
    static Conditions from_element(xml::Node element);
};

struct AuthnStatement {
    std::string authn_instant;
    std::optional<std::string> session_index;
    std::optional<std::string> session_not_on_or_after;
    std::optional<AuthnContext> context;
    std::optional<SubjectLocality> subject_locality;

    // The content of a verified saml:AuthnStatement element. Throws a Refusal if it has no
    // AuthnInstant.
    static AuthnStatement from_element(xml::Node element);
};

struct Assertion;

// The content of saml:Advice.
struct Advice {
    std::vector<std::string> assertion_id_refs;
    std::vector<std::string> assertion_uri_refs;
    std::vector<Assertion> assertions;
    std::vector<CallerElement> elements;

    // The content of a saml:Advice element.
    static Advice from_element(const VerifiedMessage &message, xml::Node element);
};

// The shape `Assertion`: a saml:Assertion.
struct Assertion {
    std::string id;
    std::string issuer;
    std::string issue_instant;
    // The verified signature that covers the assertion. Every assertion in a result has
    // one.
    CoveredBy covered_by = CoveredBy::RESPONSE_SIGNATURE;
    // True if the assertion came in a saml:EncryptedAssertion.
    bool encrypted = false;
    std::optional<Subject> subject;
    std::optional<Conditions> conditions;
    // The advice of the assertion: no item, or one.
    std::optional<Advice> advice;
    std::vector<AuthnStatement> authn_statements;
    // The attributes of all the attribute statements.
    std::vector<Attribute> attributes;
    // The number of encrypted elements in the assertion that stay encrypted.
    int64_t not_decrypted = 0;

    // The content of a saml:Assertion element. `covered_by` is the member of the same
    // name, and `confirmation` the confirmation of the subject that passed the checks,
    // if there is one. Throws a Refusal if the assertion breaks a rule of SPECIFICATION.md,
    // section 7.
    static Assertion from_element(const VerifiedMessage &message, xml::Node element,
                                  CoveredBy covered_by, std::optional<xml::Node> confirmation);
};

// ---- The results of the methods for incoming messages ----

// What the reference of a verified signature covers.
enum class SignatureTarget : uint8_t {
    // The element with the ID in the reference.
    ELEMENT,
    // The root element, with an empty reference URI.
    WHOLE_DOCUMENT,
    // The query string of the HTTP-Redirect binding.
    QUERY,
};

// What a verified signature covers for the rules of SPECIFICATION.md, section 6.3.1: the
// signed bytes of the reference, and the namespace declarations that its canonical form has.
struct SignatureCoverage {
    SignatureTarget target = SignatureTarget::ELEMENT;
    // The exclusive canonicalization transform that made the canonical form of the
    // reference. Nothing when the reference has no canonicalization transform, and for a
    // query string.
    std::optional<ReferenceTransform> canonicalization;
    // The PrefixList of that transform, with "#default" for the default namespace.
    // Exclusive canonicalization writes the declaration of a prefix that only an attribute
    // value uses (as in xsi:type) only if the list has the prefix.
    std::vector<std::string> value_prefixes;
};

// One verified signature of a message.
struct VerifiedSignature {
    // The name of the signed element in Clark notation (xml::clark_name), or "query" for the
    // signature of a query string. A text and not an xml::Name, which is a view of a document
    // that the result outlives.
    std::string element;
    // "" for the signature of a query string, and for a whole-document signature of a root
    // with no ID.
    std::string id;
    SignatureMethod algorithm = SignatureMethod::RSA_SHA256;
    // Nothing for the signature of a query string.
    std::optional<DigestMethod> digest;
    std::string certificate_sha256;
    // What the reference covers. Not in the JSON result.
    SignatureCoverage coverage;
};

// One signed element that the process removed from a message.
struct RemovedElement {
    // The name in Clark notation (xml::clark_name): the element is not in memory any more.
    std::string name;
    // "" if the element has no ID.
    std::string id;
    SignatureReason reason = SignatureReason::NOT_SIGNED;
};

struct MetadataInfo {
    std::string path;
    // The SHA-256 of the bytes of the file, 64 lowercase hexadecimal digits.
    std::string sha256;
    // "" if the metadata has no validUntil.
    std::string valid_until;
    int64_t age_seconds = 0;
};

// What each verified message has: where it came from and how it was verified.
struct Verification {
    std::vector<VerifiedSignature> signatures;
    std::vector<RemovedElement> removed;
    MetadataInfo metadata;

    // The signatures, the removed elements and the metadata file of a verified message.
    static Verification from_message(const VerifiedMessage &message);
};

// The shape `ResponseFields`: the fields of the samlp:Response element.
struct ResponseFields {
    std::optional<std::string> id;
    // The text of the saml:Issuer of the root. Nothing if the root has none.
    std::optional<std::string> issuer;
    std::optional<std::string> issue_instant;
    std::optional<std::string> destination;
    std::optional<std::string> in_response_to;
    std::optional<Status> status;
    // The content of samlp:Extensions. Nothing if the root has no such element.
    std::optional<std::vector<CallerElement>> extensions;

    // The fields of the root of a message.
    static ResponseFields from_element(xml::Node root);
};

// The result of response.verify: the shape `VerifiedResponse`. It has only data that a
// verified signature covers. A root with no signature has no fields here; its signed
// assertions are in `assertions`.
struct VerifiedResponse {
    // The fields of the root, only if the root has a verified signature.
    std::optional<ResponseFields> signed_response;
    std::vector<Assertion> assertions;
    // One entry for each accepted assertion: the key that the gate reserves and the
    // earliest time that it must keep it. Empty when the status is not success.
    std::vector<ReplayEntry> replay;
    // How the gate reserves the entries. The process does not reserve them.
    ReplayContract replay_contract;
    int64_t not_decrypted = 0;
    Verification verification;
};

// The result of authn_request.decode: the shape `DecodedAuthnRequest`. The request is in
// exactly one shape: SignedAuthnRequest if the root or the query string has a verified
// signature, and UnsignedAuthnRequest otherwise. Only the signed shape has an identity
// field.
struct DecodedAuthnRequest {
    // The unsigned shape is first, so a value that is not assigned is not a signed request.
    std::variant<UnsignedAuthnRequest, SignedAuthnRequest> request;
    // The assertion consumer service of the requester that gets the response, from the
    // metadata of the issuer of the request.
    Endpoint response_endpoint;
    Verification verification;
};

struct LogoutRequestDetails {
    NameId name_id;
    std::vector<std::string> session_indexes;
    std::optional<std::string> reason;
    std::optional<std::string> not_on_or_after;

    // The content of a verified samlp:LogoutRequest element. Throws a Refusal if it has
    // no name ID that the process can read.
    static LogoutRequestDetails from_element(const VerifiedMessage &message, xml::Node root,
                                             const ContentPolicy &policy);
};

// The fields that a LogoutRequest and a LogoutResponse both have.
struct LogoutFields {
    std::optional<std::string> id;
    std::optional<std::string> issue_instant;
    std::string issuer;
    std::optional<std::string> destination;
    std::optional<std::vector<CallerElement>> extensions;
    std::optional<std::string> relay_state;
};

// The result of logout_request.verify.
struct VerifiedLogoutRequest {
    LogoutFields fields;
    LogoutRequestDetails request;
    Verification verification;
};

// The result of logout_response.verify.
struct VerifiedLogoutResponse {
    LogoutFields fields;
    std::optional<std::string> in_response_to;
    Status status;
    Verification verification;
};

// ---- The parameters of the methods for incoming messages ----

// `message` with the binding "post": the value of the form field (SAMLRequest or
// SAMLResponse), as it came. The message is hostile input.
struct PostInput {
    std::string encoded;
};

// `message` with the binding "redirect": the raw query string of the URL, after `?`.
struct RedirectInput {
    std::string query;
};

// The parameter `message` of a method for an incoming message: the message and the binding
// that it came with. The binding is a tag, and each binding has only its own member.
using MessageInput = std::variant<PostInput, RedirectInput>;

// The level-of-assurance requirement of `require.authn_context`. A profile decides if it
// is necessary.
struct AuthnContextRequirement {
    Comparison comparison = Comparison::EXACT;
    std::vector<std::string> class_refs;
};

// `require` with the mode "solicited": the message must answer the request `request_id`
// that the caller sent, and its issuer must be `issuer`, the peer that the request went to.
struct Solicited {
    std::string request_id;
    std::string issuer;
    // The assertion consumer service location that received the response.
    std::string recipient;
    // Nothing: no freshness check. A time in UTC: each AuthnInstant must be at or after
    // it (saml2int SDP-IDP07). The caller takes the time from the `issue_instant` of the
    // JSON result of its `authn_request.create` call, not from the SAML XML.
    std::optional<std::string> force_authn_since;
    // Nothing: no level-of-assurance check.
    std::optional<AuthnContextRequirement> authn_context;
    // Nothing: no required-attribute check. A list: each name must be in an assertion.
    std::optional<std::vector<std::string>> required_attributes;
};

// `require` with the mode "unsolicited": the message must answer no request. `issuer` is
// "" for each issuer.
struct Unsolicited {
    std::string issuer;
    // The assertion consumer service location that received the response.
    std::string recipient;
    // Nothing: no level-of-assurance check.
    std::optional<AuthnContextRequirement> authn_context;
    // Nothing: no required-attribute check. A list: each name must be in an assertion.
    std::optional<std::vector<std::string>> required_attributes;
};

// What a verify method requires of the message. The request always gives the mode: a
// missing value never selects the weaker check (SPECIFICATION.md, section 6.6).
using Requirement = std::variant<Solicited, Unsolicited>;

// A response has only the binding "post": the Web Browser SSO profile does not permit a
// response with HTTP-Redirect.
struct ResponseVerifyParams {
    PostInput message;
    Requirement requirement;
};

struct AuthnRequestDecodeParams {
    MessageInput message;
};

// A logout request answers no request of the caller, so the caller expects no issuer. The
// result gives the verified issuer, and the caller matches it to its session.
struct LogoutRequestVerifyParams {
    MessageInput message;
};

// A logout response answers the logout request `request_id` that went to `issuer`.
struct LogoutResponseVerifyParams {
    MessageInput message;
    std::string request_id;
    std::string issuer;
};

// ---- The parameters and the result of the create methods ----
//
// json/decode.cpp sets the default of each parameter that the request does not have. A
// default that needs the descriptor, the metadata, the time or a new random value is the
// exception: such a member is "" or nothing, and its comment tells what the method sets.

struct ConfirmationInput {
    // "" for the destination of the response.
    std::string recipient;
    int64_t lifetime_seconds = 0;
    std::optional<std::string> address;
};

struct SubjectInput {
    NameId name_id;
    ConfirmationInput confirmation;
};

struct ConditionsInput {
    int64_t lifetime_seconds = 0;
    int64_t not_before_skew_seconds = 0;
    // One list of entity IDs for each saml:AudienceRestriction. Never empty.
    std::vector<std::vector<std::string>> audiences;
    bool one_time_use = false;
    std::optional<ProxyRestriction> proxy_restriction;
};

struct AuthnStatementInput {
    // Necessary: the process cannot know when the authentication was.
    std::string authn_instant;
    // "" for a new session index.
    std::string session_index;
    std::optional<int64_t> session_lifetime_seconds;
    // Has a class_ref, a decl_ref, or the two.
    AuthnContext context;
    std::optional<SubjectLocality> subject_locality;
};

// The shape `AssertionInput`: what response.create needs to build one assertion.
struct AssertionInput {
    SubjectInput subject;
    ConditionsInput conditions;
    std::vector<AuthnStatementInput> authn_statements;
    std::vector<Attribute> attributes;
};

struct AuthnRequestCreateParams {
    std::string idp;
    // Nothing: the first binding that the metadata has.
    std::optional<Binding> binding;
    std::string relay_state;
    AuthnRequestDetails options;
};

struct ResponseCreateParams {
    std::string sp;
    // "" for the default assertion consumer service of the metadata.
    std::string destination;
    std::string in_response_to;
    Status status;
    std::vector<AssertionInput> assertions;
    std::vector<CallerElement> extensions;
};

struct LogoutRequestCreateParams {
    std::string peer;
    NameId name_id;
    std::vector<std::string> session_indexes;
    std::optional<std::string> reason;
    std::optional<Binding> binding;
    std::string relay_state;
};

struct LogoutResponseCreateParams {
    std::string peer;
    std::string in_response_to;
    Status status;
    std::optional<Binding> binding;
    std::string relay_state;
};

// The result of a create method: the shape `EncodedMessage`.
struct EncodedMessage {
    std::string id;
    std::string issue_instant;
    Binding binding = Binding::POST;
    std::string destination;
    // "SAMLRequest" or "SAMLResponse".
    std::string form_field;
    // For the binding "post": the value of the form field.
    std::optional<std::string> encoded;
    // For the binding "redirect": the query string.
    std::optional<std::string> query;
    // Only for response.create: the IDs of the assertions.
    std::optional<std::vector<std::string>> assertion_ids;
    // Only for response.create: true if the assertions were encrypted. false is
    // possible with response.encryption=if_supported when the peer has no certificate.
    std::optional<bool> encrypted;
};

// The result of metadata.sign: the shape `SelfMetadata`.
struct SelfMetadata {
    // The signed md:EntityDescriptor as text.
    std::string xml;
    // The validUntil of the document.
    std::string valid_until;
    // The SHA-256 of the UTF-8 bytes of `xml`, 64 hexadecimal digits.
    std::string sha256;
};

// ---- The result of process.describe ----

struct LibraryInfo {
    std::string name;
    std::string version;
};

struct CertificateInfo {
    std::string sha256;
    std::string certificate;
    std::string not_after;
    bool has_key = false;

    // What process.describe gives for one certificate of the local entity.
    static CertificateInfo from_certificate(const Certificate &certificate);
};

struct ProfilePeerInfo {
    std::string entity_id;
    std::string name;
};

struct ProfileRulesInfo {
    std::string name;
    std::vector<std::string> rule_ids;
};

struct ProfileInfo {
    std::string default_name;
    std::vector<ProfilePeerInfo> peers;
    std::vector<ProfileRulesInfo> rules;
};

// The lists of `restrictions` of the default or of one peer, as words. Nothing for a list that
// the settings do not have.
struct RestrictionListsInfo {
    std::optional<std::vector<std::string>> signature_algorithms;
    std::optional<std::vector<std::string>> digest_algorithms;
    std::optional<std::vector<std::string>> encryption_algorithms;
    std::optional<std::vector<std::string>> key_transport_algorithms;
};

struct RestrictionPeerInfo {
    std::string entity_id;
    RestrictionListsInfo lists;
};

struct RestrictionsInfo {
    RestrictionListsInfo default_lists;
    std::vector<RestrictionPeerInfo> peers;
};

// One pinned certificate of a feed source in process.describe.
struct FeedCertificateInfo {
    // The SHA-256 of the DER bytes, 64 hexadecimal digits.
    std::string sha256;
    // The end of its validity in UTC. The process does not check it: a host can alert on it.
    std::string not_after;
};

// One feed source of the feed mode in process.describe: its URL and its trust decision.
struct FeedSourceInfo {
    std::string url;
    // "signature" or "configured".
    std::string mode;
    std::vector<std::string> certificate_sha256;
    // The same certificates in the order of certificate_sha256, each with its end date.
    std::vector<FeedCertificateInfo> certificates;
    bool require_valid_until = true;
};

// The result of process.describe: one shape for each mode, tagged by `mode`, with only the
// context of the mode (SPECIFICATION.md, section 5).
struct ProcessInfo {
    std::string name;
    std::string version;
    std::string interface;
    // "sp", "idp", "peers", "feed" or "publish".
    std::string mode;
    std::vector<LibraryInfo> libraries;
    // The SHA-256 of the bytes of the settings file, or nothing without --settings.
    std::optional<std::string> settings_sha256;
    // True if the system call filter of --sandbox is on the process.
    bool sandbox_system_calls = false;
    // True if the Landlock file restriction of --sandbox is on the process.
    bool sandbox_files = false;
    // The limit settings that the column of the mode has (settings.cpp), with their values.
    std::vector<std::pair<std::string, int64_t>> setting_limits;

    // The fixed limits that the methods of the mode apply: the request and response lines,
    // and the documents that the methods read (a SAML message, a metadata file or a feed).
    std::vector<std::pair<std::string, size_t>> fixed_limits;

    std::string entity_id;
    Role role = Role::SP;
    std::vector<std::string> conforms_to;
    std::string descriptor_sha256;
    std::vector<CertificateInfo> signing;
    std::vector<CertificateInfo> decryption;
    size_t retired_keys = 0;
    std::vector<Endpoint> endpoints;

    std::string metadata_dir;
    int64_t metadata_max_age_seconds = 0;
    // "signed" or "source": the trust decision that the start accepted.
    std::string metadata_trust;
    size_t metadata_trust_certificates = 0;
    // The algorithms of the signature of a metadata file: only those two lists.
    RestrictionListsInfo metadata_algorithms;

    // The effective policy. The names match the settings; "descriptor" means that the
    // verification policy is the one of the peer descriptor.
    std::string verification_signature_policy;
    std::string response_signing;
    std::string response_encryption;
    std::string response_encryption_algorithm;
    bool decryption_signed_only = false;
    bool allow_unsolicited = false;
    bool enforce_audience = true;
    bool enforce_destination_when_signed = true;
    bool enforce_authn_statement = true;
    int64_t clock_skew_seconds = 0;
    int64_t max_message_age_seconds = 0;

    // The startup interlock of the gate: the process reports entries and never reserves
    // them.
    ReplayReport replay;

    ProfileInfo profile;
    RestrictionsInfo restrictions;

    // The feed mode: the feed sources of the settings, the input folder and the store.
    std::vector<FeedSourceInfo> feed_sources;
    std::string feed_input_dir;
    std::string store_dir;

    // The publish mode: the publisher certificate and the publisher policy.
    std::vector<CertificateInfo> publisher;
    std::optional<std::string> mdrpi_publisher;
    std::optional<std::string> assets_base_url;
    int64_t publish_max_validity_seconds = 0;

    std::vector<std::string> methods;
};

// ---- The parameters and the result of metadata.describe ----

// The name of an element that the caller wants from md:Extensions.
struct ExtensionName {
    // "" for an element with no namespace.
    std::string namespace_uri;
    std::string name;
};

struct MetadataDescribeParams {
    std::string entity;
    // Nothing: the role that the local entity does not have.
    std::optional<Role> role;
    std::vector<ExtensionName> extension_names;
};

// The result of metadata.describe (metadata_description.hpp). It has the structs of
// descriptor_model.hpp, so it is not in this header.
struct MetadataDescription;
