// The lists of fixed words of the process, as types. A value of one of these types can
// only be a word of its list: a word that is not in the list does not compile. The compiler
// keeps a value as a small number, so the text of a word is made by a function.
//
// An `enum class` cannot have a method in C++. The function that gives the text of a value
// is a free function with its own name, for example role_text. No two functions have the
// same name.
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

// The role of an entity in a SAML exchange.
enum class Role {
    SP,  // A service provider.
    IDP, // An identity provider.
};

// The word of a role in the settings and in a result: "sp" or "idp".
std::string_view role_text(Role role);

// The role of a word, or nothing if the text is not "sp" or "idp".
std::optional<Role> role_from_text(std::string_view text);

// How the process trusts the metadata of peers: by a signature of a trust certificate, or
// by the caller's source. SPECIFICATION.md, section 9.5.
enum class MetadataTrust {
    SIGNED, // A metadata file must have a signature of one of the trust certificates.
    SOURCE, // The caller's source is trusted; a signature is not examined.
};

// The word of a trust mode in the settings and in process.describe: "signed" or "source".
std::string_view metadata_trust_text(MetadataTrust trust);

// The trust mode of a word, or nothing if the text is not "signed" or "source".
std::optional<MetadataTrust> metadata_trust_from_text(std::string_view text);

// The bindings that the process uses. An endpoint with a different binding is ignored.
enum class Binding {
    POST,     // HTTP-POST
    REDIRECT, // HTTP-Redirect
};

// The URI of a binding in SAML: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" or
// "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect".
std::string_view binding_uri(Binding binding);

// The binding of a URI, or nothing for the URI of a binding that the process does not use.
std::optional<Binding> binding_from_uri(std::string_view uri);

// The word of a binding in a request and in a result: "post" or "redirect".
std::string_view binding_text(Binding binding);

// The binding of a word, or nothing if the text is not "post" or "redirect".
std::optional<Binding> binding_from_text(std::string_view text);

// The type of the service provider in the eIDAS extension of a request and in the SP
// metadata: "public" or "private".
enum class SpType {
    PUBLIC,
    PRIVATE,
};

// The word of an SP type: "public" or "private".
std::string_view sp_type_text(SpType type);

// The SP type of a word, or nothing if the text is not "public" or "private".
std::optional<SpType> sp_type_from_text(std::string_view text);

// What an endpoint of an entity is for.
enum class EndpointKind {
    ASSERTION_CONSUMER_SERVICE, // md:AssertionConsumerService
    SINGLE_SIGN_ON_SERVICE,     // md:SingleSignOnService
    SINGLE_LOGOUT_SERVICE,      // md:SingleLogoutService
};

// The word of an endpoint kind in a result: "assertion_consumer_service",
// "single_sign_on_service" or "single_logout_service".
std::string_view endpoint_kind_text(EndpointKind kind);

// The contactType of an md:ContactPerson.
enum class ContactType {
    TECHNICAL,
    SUPPORT,
    ADMINISTRATIVE,
    BILLING,
    OTHER,
};

// The word of a contact type in the descriptor and in the XML: "technical", "support",
// "administrative", "billing" or "other".
std::string_view contact_type_text(ContactType type);

// The contact type of a word, or nothing if the text is not one of the five words.
std::optional<ContactType> contact_type_from_text(std::string_view text);

// The types of XML Schema that an attribute value of the descriptor can have in xsi:type.
enum class XsiType {
    STRING,  // xs:string
    ANY_URI, // xs:anyURI
};

// The local name of a type in the namespace of XML Schema: "string" or "anyURI".
std::string_view xsi_type_name(XsiType type);

// The type of a local name, or nothing if the text is not "string" or "anyURI".
std::optional<XsiType> xsi_type_from_name(std::string_view name);

// The word of the setting response.signing: what the process signs in a response.
enum class ResponseSign {
    BOTH,       // The response and each assertion.
    ASSERTIONS, // Each assertion.
};

// The word of a value in a result and in process.describe.
std::string_view response_signing_text(ResponseSign sign);

// The value of a word of the setting, or nothing if the text is not one of its words.
std::optional<ResponseSign> response_signing_from_text(std::string_view text);

// The padding of an RSA signature that the process makes. PSS is required by the eIDAS
// cryptographic profile; PKCS #1 v1.5 is the form that other identity providers expect.
enum class RsaPadding {
    PKCS1, // RSASSA-PKCS1-v1_5
    PSS,   // RSASSA-PSS with MGF1 and a salt length that is the length of the digest
};

// The word of a padding in the settings: "pkcs1" or "pss".
std::string_view rsa_padding_text(RsaPadding padding);

// The padding of a word, or nothing if the text is not "pkcs1" or "pss".
std::optional<RsaPadding> rsa_padding_from_text(std::string_view text);

// The effective signature policy of a message. RESPONSE, ASSERTIONS and EITHER are the
// policies of SPECIFICATION.md, section 6.4.4; OPTIONAL is only for an AuthnRequest; BOTH
// is the combination of WantAssertionsSigned in the descriptor and the setting
// verification.signature_policy=response.
enum class SignaturePolicy {
    RESPONSE,
    ASSERTIONS,
    EITHER,
    OPTIONAL,
    BOTH,
};

// The policy of a word, or nothing if the text is not one of its words. The setting
// verification.signature_policy accepts only response and assertions; the other words are
// for the method that tests the rules.
std::optional<SignaturePolicy> verification_signature_policy_from_text(std::string_view text);

// The word of a policy in process.describe.
std::string_view signature_policy_text(SignaturePolicy policy);

// The setting response.encryption: if the process encrypts the assertions of a response.
enum class EncryptAssertions {
    REQUIRED,     // Refuse a response when the peer has no encryption certificate.
    IF_SUPPORTED, // Encrypt only if the peer has an encryption certificate.
    NEVER,
};

std::string_view response_encryption_text(EncryptAssertions encryption);

std::optional<EncryptAssertions> response_encryption_from_text(std::string_view text);

// The key transport of the setting response.key_transport: how the process encrypts the
// random key of each encrypted assertion for the service provider.
enum class KeyTransportAlgorithm {
    RSA_OAEP_MGF1P,  // The legacy form: RSA-OAEP with MGF1 and SHA-1.
    RSA_OAEP_SHA256, // The eIDAS form: xmlenc11#rsa-oaep with SHA-256 and MGF1-SHA256.
    ECDH_ES,         // The eIDAS key agreement: ECDH-ES with ConcatKDF and an AES key wrap.
};

std::string_view key_transport_text(KeyTransportAlgorithm transport);

std::optional<KeyTransportAlgorithm> key_transport_from_text(std::string_view text);

// The setting response.encryption_algorithm: the algorithm that encrypts an assertion.
enum class DataEncryption {
    AES256_GCM,
    AES128_GCM,
    AES256_CBC,
    AES128_CBC,
};

std::string_view encryption_algorithm_text(DataEncryption encryption);

std::optional<DataEncryption> encryption_algorithm_from_text(std::string_view text);

// Why a signature is not valid for its element, or why an element was removed.
enum class SignatureReason {
    NOT_VERIFIED,    // No certificate of the issuer verifies the signature.
    WRONG_REFERENCE, // The signature is not for the element that has it.
    NO_ID,           // The signed element has no ID.
    TWO_SIGNATURES,  // The element has more than one signature.
    NOT_PERMITTED,   // The signature breaks a rule, for example its algorithm.
    NOT_SIGNED,      // The element has no signature, and no signature around it covers it.
};

// The word of a reason in a result and in an error: "not_verified", "wrong_reference",
// "no_id", "two_signatures", "not_permitted" or "not_signed".
std::string_view signature_reason_text(SignatureReason reason);

// The verified signature that covers an assertion.
enum class CoveredBy {
    OWN_SIGNATURE,       // The signature of the assertion.
    RESPONSE_SIGNATURE,  // The signature of the response.
    ENCLOSING_ASSERTION, // The signature of the assertion that the assertion is in.
};

// The word in a result: "own_signature", "response_signature" or "enclosing_assertion".
std::string_view covered_by_text(CoveredBy covered_by);

// The comparison of a samlp:RequestedAuthnContext.
enum class Comparison {
    EXACT,
    MINIMUM,
    MAXIMUM,
    BETTER,
};

// The word of a comparison: "exact", "minimum", "maximum" or "better".
std::string_view comparison_text(Comparison comparison);

// The comparison of a word, or nothing if the text is not one of the four words.
std::optional<Comparison> comparison_from_text(std::string_view text);

// The reason of a refusal.
enum class ErrorReason {
    CONDITION,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    ISSUER,
    LIMIT,
    MALFORMED,
    METADATA,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    SIGNATURE,
    UNSUPPORTED,
};

// The JSON-RPC code of a refusal.
enum class ErrorCode : int32_t {
    CONDITION = -32005,
    INTERNAL_ERROR = -32603,
    INVALID_PARAMS = -32602,
    INVALID_REQUEST = -32600,
    ISSUER = -32006,
    LIMIT = -32001,
    MALFORMED = -32002,
    METADATA = -32004,
    METHOD_NOT_FOUND = -32601,
    PARSE_ERROR = -32700,
    SIGNATURE = -32003,
    UNSUPPORTED = -32007,
};

// Why a metadata file of a peer cannot be used. SPECIFICATION.md, section 9.7.
enum class MetadataCause {
    EXPIRED,
    INVALID,
    MISSING,
    NO_CERTIFICATE,
    NO_ENDPOINT,
    NO_ISSUER,
    NO_ROLE,
    SIGNATURE,
    STALE,
};

// The SAML check that a condition refusal names.
enum class ConditionCheck {
    ASSERTION_CONSUMER_SERVICE,
    AUDIENCE,
    AUTHN_CONTEXT,
    AUTHN_STATEMENT,
    DESTINATION,
    ID,
    IN_RESPONSE_TO,
    NAME_ID_POLICY,
    PROFILE,
    REQUIRED_ATTRIBUTE,
    SESSION_INDEX,
    SUBJECT_CONFIRMATION,
    TIME,
    TYPE,
    UNKNOWN_CONDITION,
    VALID_UNTIL,
    VERSION,
};

// The stable rule ID of a profile or of the descriptor that refused a message.
enum class ErrorRule {
    DESCRIPTOR_CERT_03,
    DESCRIPTOR_ISSUE_01,
    DESCRIPTOR_SELF_01,
    EIDAS_2_4_2_REQUIRED_ATTRIBUTE,
    EIDAS_ALG_01,
    EIDAS_ATTR_01,
    EIDAS_ATTR_02,
    EIDAS_ATTR_03,
    EIDAS_ENC_01,
    EIDAS_ENC_02,
    EIDAS_IDP_07,
    EIDAS_KEY_01,
    EIDAS_KEY_02,
    EIDAS_KEY_03,
    EIDAS_KEY_04,
    EIDAS_LOA_01,
    EIDAS_LOA_02,
    EIDAS_LOA_03,
    EIDAS_MD_01,
    EIDAS_MD_02,
    EIDAS_MD_03,
    EIDAS_MD_04,
    EIDAS_MD_05,
    EIDAS_REQ_01,
    EIDAS_REQ_02,
    EIDAS_REQ_03,
    EIDAS_REQ_04,
    EIDAS_REQ_05,
    EIDAS_REQ_06,
    EIDAS_REQ_07,
    EIDAS_REQ_08,
    EIDAS_REQ_09,
    EIDAS_RESP_02,
    EIDAS_RESP_03,
    EIDAS_SIG_01,
    EIDAS_SIG_02,
    EIDAS_SIG_03,
    SAML2INT_REQ_AUTHN_CONTEXT,
    SAML2INT_SDP_ALG01,
    SAML2INT_SDP_G01,
    SAML2INT_SDP_G02,
    SAML2INT_SDP_G03,
    SAML2INT_SDP_G04,
    SAML2INT_SDP_IDP04,
    SAML2INT_SDP_IDP05,
    SAML2INT_SDP_IDP07,
    SAML2INT_SDP_IDP08,
    SAML2INT_SDP_IDP09,
    SAML2INT_SDP_IDP10,
    SAML2INT_SDP_IDP11,
    SAML2INT_SDP_IDP11B,
    SAML2INT_SDP_IDP12,
    SAML2INT_SDP_IDP14,
    SAML2INT_SDP_IDP18,
    SAML2INT_SDP_IDP24,
    SAML2INT_SDP_MD02,
    SAML2INT_SDP_MD03,
    SAML2INT_SDP_MD05,
    SAML2INT_SDP_MD06,
    SAML2INT_SDP_MD07,
    SAML2INT_SDP_MD08,
    SAML2INT_SDP_SP02,
    SAML2INT_SDP_SP04,
    SAML2INT_SDP_SP05,
    SAML2INT_SDP_SP06,
    SAML2INT_SDP_SP07,
    SAML2INT_SDP_SP25,
    SAML2INT_SIA_3_3,
    SAML2INT_SIA_3_3_1,
    SAML2INT_SIA_3_5,
};

// The stable word for the cause of a refusal.
enum class ErrorDetail {
    ADVICE,
    ASSERTION,
    ASSERTION_CONSUMER_SERVICE,
    ASSERTION_ISSUER,
    ATTRIBUTE,
    ATTRIBUTE_STATEMENT,
    ATTRIBUTE_VALUE,
    AUTHN_CONTEXT,
    AUTHN_REQUEST,
    AUTHN_STATEMENT,
    BASE64,
    BATCH,
    BINDING,
    BODY_CHANGED,
    BODY_HASH,
    BOOLEAN,
    CANONICALIZATION,
    CERTIFICATE,
    COMPARISON,
    CONDITIONS,
    COPY,
    DECRYPTION,
    DEFLATE,
    DESCRIPTOR,
    DESCRIPTOR_HASH,
    DESCRIPTOR_TOO_LARGE,
    DIGEST,
    DOCTYPE,
    DOCUMENT_TOO_LARGE,
    DUPLICATE_ID,
    DUPLICATE_MEMBER,
    EIDAS,
    ELEMENT,
    ENCODING,
    ENCRYPT,
    ENCRYPTED_DEPTH,
    ENCRYPTION_CONTEXT,
    ENDPOINT,
    ENTITY_ID,
    EXTENSIONS,
    FORCE_AUTHN,
    FORCE_AUTHN_SINCE,
    FORMAT,
    ID,
    IDP_ENTRY,
    INFLATE,
    INHERIT,
    INVALID,
    IO,
    IS_PASSIVE,
    IS_REQUIRED,
    ISSUER,
    JSON,
    JSON_DEPTH,
    KEY,
    KEY_OPERATIONS,
    KEY_USE,
    KEYS_MANAGER,
    LOGOUT_REQUEST,
    LOGOUT_RESPONSE,
    MDRPI,
    MESSAGE_TOO_LARGE,
    MESSAGE_TYPE,
    METHOD,
    METHOD_NOT_FOUND,
    MISSING,
    MISSING_MEMBER,
    MISSING_PARAMETER,
    MODE,
    NAME_ID,
    NAME_ID_POLICY,
    NAMESPACE,
    NAMESPACE_TOO_LONG,
    NO_ASSERTION,
    NO_ID,
    NO_ISSUER,
    NO_ROLE,
    NOT_AN_ENTITY_DESCRIPTOR,
    NOT_AN_ENTITY_ID,
    NOT_AN_OBJECT,
    NOT_EXPECTED,
    NOT_JSON,
    NOT_PERMITTED,
    NOT_SIGNED,
    NOT_VERIFIED,
    NOT_XML,
    NUMBER,
    OUT_OF_MEMORY,
    OUT_OF_RANGE,
    OWN_MESSAGE,
    OWN_SIGNATURE,
    PARSER,
    PARSER_LIMIT,
    PROFILE,
    PROXY_RESTRICTION,
    QUERY,
    RANDOM,
    READ,
    RECIPIENT,
    REDIRECT,
    RELAY_STATE,
    REPLAY,
    REPLAY_ENTRIES,
    REQUEST_TOO_LARGE,
    REQUESTED_ATTRIBUTES,
    REQUESTED_AUTHN_CONTEXT,
    REQUIRED_ATTRIBUTES,
    RESPONSE,
    RESPONSE_TOO_LARGE,
    ROLE,
    ROOT,
    SCHEMA,
    SCOPING,
    SERIALIZE,
    SESSION_INDEX,
    SIGN,
    SIGNATURE_CONTEXT,
    SIGNED_DEPTH,
    SIGNING_KEY,
    SP_TYPE,
    STATUS,
    SUBJECT,
    SUBJECT_CONFIRMATION,
    SUBJECT_LOCALITY,
    TEXT,
    TIME,
    TOO_DEEP,
    TOO_MANY_ATTRIBUTES,
    TOO_MANY_ELEMENTS,
    TOO_MANY_ENCRYPTED,
    TOO_MANY_NAMESPACES,
    TOO_MANY_SIGNATURES,
    TWO_ISSUERS,
    TWO_SIGNATURES,
    UNKNOWN_MEMBER,
    UNKNOWN_PARAMETER,
    VALID_UNTIL,
    VERSION,
    WRONG_REFERENCE,
    WRONG_TYPE,
    XML_CHARACTER,
    XML_ID,
};

// The JSON-RPC code of a reason.
ErrorCode error_code(ErrorReason reason);

// The word of an error reason in data.reason.
std::string_view error_reason_text(ErrorReason reason);

// The word of a metadata cause in data.cause.
std::string_view metadata_cause_text(MetadataCause cause);

// The word of a condition check in data.check.
std::string_view condition_check_text(ConditionCheck check);

// The stable rule ID in data.rule.
std::string_view error_rule_text(ErrorRule rule);

// The stable detail word in data.detail.
std::string_view error_detail_text(ErrorDetail detail);

// The detail of a word, or nothing if the word is not a known detail.
std::optional<ErrorDetail> error_detail_from_text(std::string_view text);

// Two values of SAML that the code names. The lists of these values are open: a message can
// have a value that is not here, so they are text and not an enum.
// The status code of a response with no error.
inline constexpr char STATUS_SUCCESS[] = "urn:oasis:names:tc:SAML:2.0:status:Success";
// The method of a subject confirmation for a web browser login.
inline constexpr char METHOD_BEARER[] = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
