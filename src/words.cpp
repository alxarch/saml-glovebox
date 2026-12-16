#include "words.hpp"

std::string_view role_text(Role role) {
    // The compiler stops if a role has no `case` here.
    switch (role) {
    case Role::SP:
        return "sp";
    case Role::IDP:
        return "idp";
    }
    return "";
}

std::optional<Role> role_from_text(std::string_view text) {
    if (text == "sp") {
        return Role::SP;
    }
    if (text == "idp") {
        return Role::IDP;
    }
    return std::nullopt;
}

std::string_view metadata_trust_text(MetadataTrust trust) {
    switch (trust) {
    case MetadataTrust::SIGNED:
        return "signed";
    case MetadataTrust::SOURCE:
        return "source";
    }
    return "";
}

std::optional<MetadataTrust> metadata_trust_from_text(std::string_view text) {
    if (text == "signed") {
        return MetadataTrust::SIGNED;
    }
    if (text == "source") {
        return MetadataTrust::SOURCE;
    }
    return std::nullopt;
}

std::string_view endpoint_kind_text(EndpointKind kind) {
    switch (kind) {
    case EndpointKind::ASSERTION_CONSUMER_SERVICE:
        return "assertion_consumer_service";
    case EndpointKind::SINGLE_SIGN_ON_SERVICE:
        return "single_sign_on_service";
    case EndpointKind::SINGLE_LOGOUT_SERVICE:
        return "single_logout_service";
    }
    return "";
}

std::string_view response_signing_text(ResponseSign sign) {
    switch (sign) {
    case ResponseSign::BOTH:
        return "both";
    case ResponseSign::ASSERTIONS:
        return "assertions";
    }
    return "";
}

std::optional<ResponseSign> response_signing_from_text(std::string_view text) {
    if (text == "both") {
        return ResponseSign::BOTH;
    }
    if (text == "assertions") {
        return ResponseSign::ASSERTIONS;
    }
    return std::nullopt;
}

std::optional<SignaturePolicy> verification_signature_policy_from_text(std::string_view text) {
    if (text == "response") {
        return SignaturePolicy::RESPONSE;
    }
    if (text == "assertions") {
        return SignaturePolicy::ASSERTIONS;
    }
    if (text == "either") {
        return SignaturePolicy::EITHER;
    }
    if (text == "optional") {
        return SignaturePolicy::OPTIONAL;
    }
    if (text == "both") {
        return SignaturePolicy::BOTH;
    }
    return std::nullopt;
}

std::string_view rsa_padding_text(RsaPadding padding) {
    switch (padding) {
    case RsaPadding::PKCS1:
        return "pkcs1";
    case RsaPadding::PSS:
        return "pss";
    }
    return "";
}

std::optional<RsaPadding> rsa_padding_from_text(std::string_view text) {
    if (text == "pkcs1") {
        return RsaPadding::PKCS1;
    }
    if (text == "pss") {
        return RsaPadding::PSS;
    }
    return std::nullopt;
}

std::string_view signature_policy_text(SignaturePolicy policy) {
    switch (policy) {
    case SignaturePolicy::RESPONSE:
        return "response";
    case SignaturePolicy::ASSERTIONS:
        return "assertions";
    case SignaturePolicy::EITHER:
        return "either";
    case SignaturePolicy::OPTIONAL:
        return "optional";
    case SignaturePolicy::BOTH:
        return "both";
    }
    return "";
}

std::string_view response_encryption_text(EncryptAssertions encryption) {
    switch (encryption) {
    case EncryptAssertions::REQUIRED:
        return "required";
    case EncryptAssertions::IF_SUPPORTED:
        return "if_supported";
    case EncryptAssertions::NEVER:
        return "never";
    }
    return "";
}

std::optional<EncryptAssertions> response_encryption_from_text(std::string_view text) {
    if (text == "required") {
        return EncryptAssertions::REQUIRED;
    }
    if (text == "if_supported") {
        return EncryptAssertions::IF_SUPPORTED;
    }
    if (text == "never") {
        return EncryptAssertions::NEVER;
    }
    return std::nullopt;
}

std::string_view key_transport_text(KeyTransportAlgorithm transport) {
    switch (transport) {
    case KeyTransportAlgorithm::RSA_OAEP_MGF1P:
        return "rsa-oaep-mgf1p";
    case KeyTransportAlgorithm::RSA_OAEP_SHA256:
        return "rsa-oaep-sha256";
    case KeyTransportAlgorithm::ECDH_ES:
        return "ecdh-es";
    }
    return "";
}

std::optional<KeyTransportAlgorithm> key_transport_from_text(std::string_view text) {
    if (text == "rsa-oaep-mgf1p") {
        return KeyTransportAlgorithm::RSA_OAEP_MGF1P;
    }
    if (text == "rsa-oaep-sha256") {
        return KeyTransportAlgorithm::RSA_OAEP_SHA256;
    }
    if (text == "ecdh-es") {
        return KeyTransportAlgorithm::ECDH_ES;
    }
    return std::nullopt;
}

std::string_view encryption_algorithm_text(DataEncryption encryption) {
    switch (encryption) {
    case DataEncryption::AES256_GCM:
        return "aes256-gcm";
    case DataEncryption::AES128_GCM:
        return "aes128-gcm";
    case DataEncryption::AES256_CBC:
        return "aes256-cbc";
    case DataEncryption::AES128_CBC:
        return "aes128-cbc";
    }
    return "";
}

std::optional<DataEncryption> encryption_algorithm_from_text(std::string_view text) {
    if (text == "aes256-gcm") {
        return DataEncryption::AES256_GCM;
    }
    if (text == "aes128-gcm") {
        return DataEncryption::AES128_GCM;
    }
    if (text == "aes256-cbc") {
        return DataEncryption::AES256_CBC;
    }
    if (text == "aes128-cbc") {
        return DataEncryption::AES128_CBC;
    }
    return std::nullopt;
}

std::string_view binding_uri(Binding binding) {
    switch (binding) {
    case Binding::POST:
        return "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    case Binding::REDIRECT:
        return "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    }
    return "";
}

std::optional<Binding> binding_from_uri(std::string_view uri) {
    if (uri == binding_uri(Binding::POST)) {
        return Binding::POST;
    }
    if (uri == binding_uri(Binding::REDIRECT)) {
        return Binding::REDIRECT;
    }
    return std::nullopt;
}

std::string_view binding_text(Binding binding) {
    switch (binding) {
    case Binding::POST:
        return "post";
    case Binding::REDIRECT:
        return "redirect";
    }
    return "";
}

std::optional<Binding> binding_from_text(std::string_view text) {
    if (text == "post") {
        return Binding::POST;
    }
    if (text == "redirect") {
        return Binding::REDIRECT;
    }
    return std::nullopt;
}

std::string_view sp_type_text(SpType type) {
    switch (type) {
    case SpType::PUBLIC:
        return "public";
    case SpType::PRIVATE:
        return "private";
    }
    return "";
}

std::optional<SpType> sp_type_from_text(std::string_view text) {
    if (text == "public") {
        return SpType::PUBLIC;
    }
    if (text == "private") {
        return SpType::PRIVATE;
    }
    return std::nullopt;
}

std::string_view signature_reason_text(SignatureReason reason) {
    switch (reason) {
    case SignatureReason::NOT_VERIFIED:
        return "not_verified";
    case SignatureReason::WRONG_REFERENCE:
        return "wrong_reference";
    case SignatureReason::NO_ID:
        return "no_id";
    case SignatureReason::TWO_SIGNATURES:
        return "two_signatures";
    case SignatureReason::NOT_PERMITTED:
        return "not_permitted";
    case SignatureReason::NOT_SIGNED:
        return "not_signed";
    }
    return "";
}

std::string_view covered_by_text(CoveredBy covered_by) {
    switch (covered_by) {
    case CoveredBy::OWN_SIGNATURE:
        return "own_signature";
    case CoveredBy::RESPONSE_SIGNATURE:
        return "response_signature";
    case CoveredBy::ENCLOSING_ASSERTION:
        return "enclosing_assertion";
    }
    return "";
}

std::string_view comparison_text(Comparison comparison) {
    switch (comparison) {
    case Comparison::EXACT:
        return "exact";
    case Comparison::MINIMUM:
        return "minimum";
    case Comparison::MAXIMUM:
        return "maximum";
    case Comparison::BETTER:
        return "better";
    }
    return "";
}

std::optional<Comparison> comparison_from_text(std::string_view text) {
    if (text == "exact") {
        return Comparison::EXACT;
    }
    if (text == "minimum") {
        return Comparison::MINIMUM;
    }
    if (text == "maximum") {
        return Comparison::MAXIMUM;
    }
    if (text == "better") {
        return Comparison::BETTER;
    }
    return std::nullopt;
}

std::string_view contact_type_text(ContactType type) {
    switch (type) {
    case ContactType::TECHNICAL:
        return "technical";
    case ContactType::SUPPORT:
        return "support";
    case ContactType::ADMINISTRATIVE:
        return "administrative";
    case ContactType::BILLING:
        return "billing";
    case ContactType::OTHER:
        return "other";
    }
    return "";
}

std::optional<ContactType> contact_type_from_text(std::string_view text) {
    for (ContactType type :
         {ContactType::TECHNICAL, ContactType::SUPPORT, ContactType::ADMINISTRATIVE,
          ContactType::BILLING, ContactType::OTHER}) {
        if (text == contact_type_text(type)) {
            return type;
        }
    }
    return std::nullopt;
}

std::string_view xsi_type_name(XsiType type) {
    switch (type) {
    case XsiType::STRING:
        return "string";
    case XsiType::ANY_URI:
        return "anyURI";
    }
    return "";
}

std::optional<XsiType> xsi_type_from_name(std::string_view name) {
    if (name == "string") {
        return XsiType::STRING;
    }
    if (name == "anyURI") {
        return XsiType::ANY_URI;
    }
    return std::nullopt;
}

// The word of an error reason in data.reason.
std::string_view error_reason_text(ErrorReason value) {
    switch (value) {
    case ErrorReason::CONDITION:
        return "condition";
    case ErrorReason::INTERNAL_ERROR:
        return "internal_error";
    case ErrorReason::INVALID_PARAMS:
        return "invalid_params";
    case ErrorReason::INVALID_REQUEST:
        return "invalid_request";
    case ErrorReason::ISSUER:
        return "issuer";
    case ErrorReason::LIMIT:
        return "limit";
    case ErrorReason::MALFORMED:
        return "malformed";
    case ErrorReason::METADATA:
        return "metadata";
    case ErrorReason::METHOD_NOT_FOUND:
        return "method_not_found";
    case ErrorReason::PARSE_ERROR:
        return "parse_error";
    case ErrorReason::SIGNATURE:
        return "signature";
    case ErrorReason::UNSUPPORTED:
        return "unsupported";
    }
    return "";
}

// The word of a metadata cause in data.cause.
std::string_view metadata_cause_text(MetadataCause value) {
    switch (value) {
    case MetadataCause::EXPIRED:
        return "expired";
    case MetadataCause::INVALID:
        return "invalid";
    case MetadataCause::MISSING:
        return "missing";
    case MetadataCause::NO_CERTIFICATE:
        return "no_certificate";
    case MetadataCause::NO_ENDPOINT:
        return "no_endpoint";
    case MetadataCause::NO_ISSUER:
        return "no_issuer";
    case MetadataCause::NO_ROLE:
        return "no_role";
    case MetadataCause::SIGNATURE:
        return "signature";
    case MetadataCause::STALE:
        return "stale";
    }
    return "";
}

// The word of a condition check in data.check.
std::string_view condition_check_text(ConditionCheck value) {
    switch (value) {
    case ConditionCheck::ASSERTION_CONSUMER_SERVICE:
        return "assertion_consumer_service";
    case ConditionCheck::AUDIENCE:
        return "audience";
    case ConditionCheck::AUTHN_CONTEXT:
        return "authn_context";
    case ConditionCheck::AUTHN_STATEMENT:
        return "authn_statement";
    case ConditionCheck::DESTINATION:
        return "destination";
    case ConditionCheck::ID:
        return "id";
    case ConditionCheck::IN_RESPONSE_TO:
        return "in_response_to";
    case ConditionCheck::NAME_ID_POLICY:
        return "name_id_policy";
    case ConditionCheck::PROFILE:
        return "profile";
    case ConditionCheck::REQUIRED_ATTRIBUTE:
        return "required_attribute";
    case ConditionCheck::SESSION_INDEX:
        return "session_index";
    case ConditionCheck::SUBJECT_CONFIRMATION:
        return "subject_confirmation";
    case ConditionCheck::TIME:
        return "time";
    case ConditionCheck::TYPE:
        return "type";
    case ConditionCheck::UNKNOWN_CONDITION:
        return "unknown_condition";
    case ConditionCheck::VALID_UNTIL:
        return "valid_until";
    case ConditionCheck::VERSION:
        return "version";
    }
    return "";
}

// The stable rule ID in data.rule.
std::string_view error_rule_text(ErrorRule value) {
    switch (value) {
    case ErrorRule::DESCRIPTOR_CERT_03:
        return "descriptor-CERT-03";
    case ErrorRule::DESCRIPTOR_ISSUE_01:
        return "descriptor-ISSUE-01";
    case ErrorRule::DESCRIPTOR_SELF_01:
        return "descriptor-SELF-01";
    case ErrorRule::EIDAS_2_4_2_REQUIRED_ATTRIBUTE:
        return "eidas-2.4.2-required-attribute";
    case ErrorRule::EIDAS_ALG_01:
        return "eidas-ALG-01";
    case ErrorRule::EIDAS_ATTR_01:
        return "eidas-ATTR-01";
    case ErrorRule::EIDAS_ATTR_02:
        return "eidas-ATTR-02";
    case ErrorRule::EIDAS_ATTR_03:
        return "eidas-ATTR-03";
    case ErrorRule::EIDAS_ENC_01:
        return "eidas-ENC-01";
    case ErrorRule::EIDAS_ENC_02:
        return "eidas-ENC-02";
    case ErrorRule::EIDAS_IDP_07:
        return "eidas-IDP-07";
    case ErrorRule::EIDAS_KEY_01:
        return "eidas-KEY-01";
    case ErrorRule::EIDAS_KEY_02:
        return "eidas-KEY-02";
    case ErrorRule::EIDAS_KEY_03:
        return "eidas-KEY-03";
    case ErrorRule::EIDAS_KEY_04:
        return "eidas-KEY-04";
    case ErrorRule::EIDAS_LOA_01:
        return "eidas-LOA-01";
    case ErrorRule::EIDAS_LOA_02:
        return "eidas-LOA-02";
    case ErrorRule::EIDAS_LOA_03:
        return "eidas-LOA-03";
    case ErrorRule::EIDAS_MD_01:
        return "eidas-MD-01";
    case ErrorRule::EIDAS_MD_02:
        return "eidas-MD-02";
    case ErrorRule::EIDAS_MD_03:
        return "eidas-MD-03";
    case ErrorRule::EIDAS_MD_04:
        return "eidas-MD-04";
    case ErrorRule::EIDAS_MD_05:
        return "eidas-MD-05";
    case ErrorRule::EIDAS_REQ_01:
        return "eidas-REQ-01";
    case ErrorRule::EIDAS_REQ_02:
        return "eidas-REQ-02";
    case ErrorRule::EIDAS_REQ_03:
        return "eidas-REQ-03";
    case ErrorRule::EIDAS_REQ_04:
        return "eidas-REQ-04";
    case ErrorRule::EIDAS_REQ_05:
        return "eidas-REQ-05";
    case ErrorRule::EIDAS_REQ_06:
        return "eidas-REQ-06";
    case ErrorRule::EIDAS_REQ_07:
        return "eidas-REQ-07";
    case ErrorRule::EIDAS_REQ_08:
        return "eidas-REQ-08";
    case ErrorRule::EIDAS_REQ_09:
        return "eidas-REQ-09";
    case ErrorRule::EIDAS_RESP_02:
        return "eidas-RESP-02";
    case ErrorRule::EIDAS_RESP_03:
        return "eidas-RESP-03";
    case ErrorRule::EIDAS_SIG_01:
        return "eidas-SIG-01";
    case ErrorRule::EIDAS_SIG_02:
        return "eidas-SIG-02";
    case ErrorRule::EIDAS_SIG_03:
        return "eidas-SIG-03";
    case ErrorRule::SAML2INT_REQ_AUTHN_CONTEXT:
        return "saml2int-REQ-AUTHN-CONTEXT";
    case ErrorRule::SAML2INT_SDP_ALG01:
        return "saml2int-SDP-ALG01";
    case ErrorRule::SAML2INT_SDP_G01:
        return "saml2int-SDP-G01";
    case ErrorRule::SAML2INT_SDP_G02:
        return "saml2int-SDP-G02";
    case ErrorRule::SAML2INT_SDP_G03:
        return "saml2int-SDP-G03";
    case ErrorRule::SAML2INT_SDP_G04:
        return "saml2int-SDP-G04";
    case ErrorRule::SAML2INT_SDP_IDP04:
        return "saml2int-SDP-IDP04";
    case ErrorRule::SAML2INT_SDP_IDP05:
        return "saml2int-SDP-IDP05";
    case ErrorRule::SAML2INT_SDP_IDP07:
        return "saml2int-SDP-IDP07";
    case ErrorRule::SAML2INT_SDP_IDP08:
        return "saml2int-SDP-IDP08";
    case ErrorRule::SAML2INT_SDP_IDP09:
        return "saml2int-SDP-IDP09";
    case ErrorRule::SAML2INT_SDP_IDP10:
        return "saml2int-SDP-IDP10";
    case ErrorRule::SAML2INT_SDP_IDP11:
        return "saml2int-SDP-IDP11";
    case ErrorRule::SAML2INT_SDP_IDP11B:
        return "saml2int-SDP-IDP11b";
    case ErrorRule::SAML2INT_SDP_IDP12:
        return "saml2int-SDP-IDP12";
    case ErrorRule::SAML2INT_SDP_IDP14:
        return "saml2int-SDP-IDP14";
    case ErrorRule::SAML2INT_SDP_IDP18:
        return "saml2int-SDP-IDP18";
    case ErrorRule::SAML2INT_SDP_IDP24:
        return "saml2int-SDP-IDP24";
    case ErrorRule::SAML2INT_SDP_MD02:
        return "saml2int-SDP-MD02";
    case ErrorRule::SAML2INT_SDP_MD03:
        return "saml2int-SDP-MD03";
    case ErrorRule::SAML2INT_SDP_MD05:
        return "saml2int-SDP-MD05";
    case ErrorRule::SAML2INT_SDP_MD06:
        return "saml2int-SDP-MD06";
    case ErrorRule::SAML2INT_SDP_MD07:
        return "saml2int-SDP-MD07";
    case ErrorRule::SAML2INT_SDP_MD08:
        return "saml2int-SDP-MD08";
    case ErrorRule::SAML2INT_SDP_SP02:
        return "saml2int-SDP-SP02";
    case ErrorRule::SAML2INT_SDP_SP04:
        return "saml2int-SDP-SP04";
    case ErrorRule::SAML2INT_SDP_SP05:
        return "saml2int-SDP-SP05";
    case ErrorRule::SAML2INT_SDP_SP06:
        return "saml2int-SDP-SP06";
    case ErrorRule::SAML2INT_SDP_SP07:
        return "saml2int-SDP-SP07";
    case ErrorRule::SAML2INT_SDP_SP25:
        return "saml2int-SDP-SP25";
    case ErrorRule::SAML2INT_SIA_3_3:
        return "saml2int-SIA-3.3";
    case ErrorRule::SAML2INT_SIA_3_3_1:
        return "saml2int-SIA-3.3.1";
    case ErrorRule::SAML2INT_SIA_3_5:
        return "saml2int-SIA-3.5";
    }
    return "";
}

// The stable detail word in data.detail.
std::string_view error_detail_text(ErrorDetail value) {
    switch (value) {
    case ErrorDetail::ADVICE:
        return "advice";
    case ErrorDetail::ASSERTION:
        return "assertion";
    case ErrorDetail::ASSERTION_CONSUMER_SERVICE:
        return "assertion_consumer_service";
    case ErrorDetail::ASSERTION_ISSUER:
        return "assertion_issuer";
    case ErrorDetail::ATTRIBUTE:
        return "attribute";
    case ErrorDetail::ATTRIBUTE_STATEMENT:
        return "attribute_statement";
    case ErrorDetail::ATTRIBUTE_VALUE:
        return "attribute_value";
    case ErrorDetail::AUTHN_CONTEXT:
        return "authn_context";
    case ErrorDetail::AUTHN_REQUEST:
        return "authn_request";
    case ErrorDetail::AUTHN_STATEMENT:
        return "authn_statement";
    case ErrorDetail::BASE64:
        return "base64";
    case ErrorDetail::BATCH:
        return "batch";
    case ErrorDetail::BINDING:
        return "binding";
    case ErrorDetail::BODY_CHANGED:
        return "body_changed";
    case ErrorDetail::BODY_HASH:
        return "body_hash";
    case ErrorDetail::BOOLEAN:
        return "boolean";
    case ErrorDetail::CANONICALIZATION:
        return "canonicalization";
    case ErrorDetail::CERTIFICATE:
        return "certificate";
    case ErrorDetail::COMPARISON:
        return "comparison";
    case ErrorDetail::CONDITIONS:
        return "conditions";
    case ErrorDetail::COPY:
        return "copy";
    case ErrorDetail::DECRYPTION:
        return "decryption";
    case ErrorDetail::DEFLATE:
        return "deflate";
    case ErrorDetail::DESCRIPTOR:
        return "descriptor";
    case ErrorDetail::DESCRIPTOR_HASH:
        return "descriptor_hash";
    case ErrorDetail::DESCRIPTOR_TOO_LARGE:
        return "descriptor_too_large";
    case ErrorDetail::DIGEST:
        return "digest";
    case ErrorDetail::DOCTYPE:
        return "doctype";
    case ErrorDetail::DOCUMENT_TOO_LARGE:
        return "document_too_large";
    case ErrorDetail::DUPLICATE_ID:
        return "duplicate_id";
    case ErrorDetail::DUPLICATE_MEMBER:
        return "duplicate_member";
    case ErrorDetail::EIDAS:
        return "eidas";
    case ErrorDetail::ELEMENT:
        return "element";
    case ErrorDetail::ENCODING:
        return "encoding";
    case ErrorDetail::ENCRYPT:
        return "encrypt";
    case ErrorDetail::ENCRYPTED_DEPTH:
        return "encrypted_depth";
    case ErrorDetail::ENCRYPTION_CONTEXT:
        return "encryption_context";
    case ErrorDetail::ENDPOINT:
        return "endpoint";
    case ErrorDetail::ENTITY_ID:
        return "entity_id";
    case ErrorDetail::EXTENSIONS:
        return "extensions";
    case ErrorDetail::FORCE_AUTHN:
        return "force_authn";
    case ErrorDetail::FORCE_AUTHN_SINCE:
        return "force_authn_since";
    case ErrorDetail::FORMAT:
        return "format";
    case ErrorDetail::ID:
        return "id";
    case ErrorDetail::IDP_ENTRY:
        return "idp_entry";
    case ErrorDetail::INFLATE:
        return "inflate";
    case ErrorDetail::INHERIT:
        return "inherit";
    case ErrorDetail::INVALID:
        return "invalid";
    case ErrorDetail::IO:
        return "io";
    case ErrorDetail::IS_PASSIVE:
        return "is_passive";
    case ErrorDetail::IS_REQUIRED:
        return "is_required";
    case ErrorDetail::ISSUER:
        return "issuer";
    case ErrorDetail::JSON:
        return "json";
    case ErrorDetail::JSON_DEPTH:
        return "json_depth";
    case ErrorDetail::KEY:
        return "key";
    case ErrorDetail::KEY_OPERATIONS:
        return "key_operations";
    case ErrorDetail::KEY_USE:
        return "key_use";
    case ErrorDetail::KEYS_MANAGER:
        return "keys_manager";
    case ErrorDetail::LOGOUT_REQUEST:
        return "logout_request";
    case ErrorDetail::LOGOUT_RESPONSE:
        return "logout_response";
    case ErrorDetail::MDRPI:
        return "mdrpi";
    case ErrorDetail::MESSAGE_TOO_LARGE:
        return "message_too_large";
    case ErrorDetail::MESSAGE_TYPE:
        return "message_type";
    case ErrorDetail::METHOD:
        return "method";
    case ErrorDetail::METHOD_NOT_FOUND:
        return "method_not_found";
    case ErrorDetail::MISSING:
        return "missing";
    case ErrorDetail::MISSING_MEMBER:
        return "missing_member";
    case ErrorDetail::MISSING_PARAMETER:
        return "missing_parameter";
    case ErrorDetail::MODE:
        return "mode";
    case ErrorDetail::NAME_ID:
        return "name_id";
    case ErrorDetail::NAME_ID_POLICY:
        return "name_id_policy";
    case ErrorDetail::NAMESPACE:
        return "namespace";
    case ErrorDetail::NAMESPACE_TOO_LONG:
        return "namespace_too_long";
    case ErrorDetail::NO_ASSERTION:
        return "no_assertion";
    case ErrorDetail::NO_ID:
        return "no_id";
    case ErrorDetail::NO_ISSUER:
        return "no_issuer";
    case ErrorDetail::NO_ROLE:
        return "no_role";
    case ErrorDetail::NOT_AN_ENTITY_DESCRIPTOR:
        return "not_an_entity_descriptor";
    case ErrorDetail::NOT_AN_ENTITY_ID:
        return "not_an_entity_id";
    case ErrorDetail::NOT_AN_OBJECT:
        return "not_an_object";
    case ErrorDetail::NOT_EXPECTED:
        return "not_expected";
    case ErrorDetail::NOT_JSON:
        return "not_json";
    case ErrorDetail::NOT_PERMITTED:
        return "not_permitted";
    case ErrorDetail::NOT_SIGNED:
        return "not_signed";
    case ErrorDetail::NOT_VERIFIED:
        return "not_verified";
    case ErrorDetail::NOT_XML:
        return "not_xml";
    case ErrorDetail::NUMBER:
        return "number";
    case ErrorDetail::OUT_OF_MEMORY:
        return "out_of_memory";
    case ErrorDetail::OUT_OF_RANGE:
        return "out_of_range";
    case ErrorDetail::OWN_MESSAGE:
        return "own_message";
    case ErrorDetail::OWN_SIGNATURE:
        return "own_signature";
    case ErrorDetail::PARSER:
        return "parser";
    case ErrorDetail::PARSER_LIMIT:
        return "parser_limit";
    case ErrorDetail::PROFILE:
        return "profile";
    case ErrorDetail::PROXY_RESTRICTION:
        return "proxy_restriction";
    case ErrorDetail::QUERY:
        return "query";
    case ErrorDetail::RANDOM:
        return "random";
    case ErrorDetail::READ:
        return "read";
    case ErrorDetail::RECIPIENT:
        return "recipient";
    case ErrorDetail::REDIRECT:
        return "redirect";
    case ErrorDetail::RELAY_STATE:
        return "relay_state";
    case ErrorDetail::REPLAY:
        return "replay";
    case ErrorDetail::REPLAY_ENTRIES:
        return "replay_entries";
    case ErrorDetail::REQUEST_TOO_LARGE:
        return "request_too_large";
    case ErrorDetail::REQUESTED_ATTRIBUTES:
        return "requested_attributes";
    case ErrorDetail::REQUESTED_AUTHN_CONTEXT:
        return "requested_authn_context";
    case ErrorDetail::REQUIRED_ATTRIBUTES:
        return "required_attributes";
    case ErrorDetail::RESPONSE:
        return "response";
    case ErrorDetail::RESPONSE_TOO_LARGE:
        return "response_too_large";
    case ErrorDetail::ROLE:
        return "role";
    case ErrorDetail::ROOT:
        return "root";
    case ErrorDetail::SCHEMA:
        return "schema";
    case ErrorDetail::SCOPING:
        return "scoping";
    case ErrorDetail::SERIALIZE:
        return "serialize";
    case ErrorDetail::SESSION_INDEX:
        return "session_index";
    case ErrorDetail::SIGN:
        return "sign";
    case ErrorDetail::SIGNATURE_CONTEXT:
        return "signature_context";
    case ErrorDetail::SIGNED_DEPTH:
        return "signed_depth";
    case ErrorDetail::SIGNING_KEY:
        return "signing_key";
    case ErrorDetail::SP_TYPE:
        return "sp_type";
    case ErrorDetail::STATUS:
        return "status";
    case ErrorDetail::SUBJECT:
        return "subject";
    case ErrorDetail::SUBJECT_CONFIRMATION:
        return "subject_confirmation";
    case ErrorDetail::SUBJECT_LOCALITY:
        return "subject_locality";
    case ErrorDetail::TEXT:
        return "text";
    case ErrorDetail::TIME:
        return "time";
    case ErrorDetail::TOO_DEEP:
        return "too_deep";
    case ErrorDetail::TOO_MANY_ATTRIBUTES:
        return "too_many_attributes";
    case ErrorDetail::TOO_MANY_ELEMENTS:
        return "too_many_elements";
    case ErrorDetail::TOO_MANY_ENCRYPTED:
        return "too_many_encrypted";
    case ErrorDetail::TOO_MANY_NAMESPACES:
        return "too_many_namespaces";
    case ErrorDetail::TOO_MANY_SIGNATURES:
        return "too_many_signatures";
    case ErrorDetail::TWO_ISSUERS:
        return "two_issuers";
    case ErrorDetail::TWO_SIGNATURES:
        return "two_signatures";
    case ErrorDetail::UNKNOWN_MEMBER:
        return "unknown_member";
    case ErrorDetail::UNKNOWN_PARAMETER:
        return "unknown_parameter";
    case ErrorDetail::VALID_UNTIL:
        return "valid_until";
    case ErrorDetail::VERSION:
        return "version";
    case ErrorDetail::WRONG_REFERENCE:
        return "wrong_reference";
    case ErrorDetail::WRONG_TYPE:
        return "wrong_type";
    case ErrorDetail::XML_CHARACTER:
        return "xml_character";
    case ErrorDetail::XML_ID:
        return "xml_id";
    }
    return "";
}

// The detail of a word, or nothing if the word is not a known detail.
std::optional<ErrorDetail> error_detail_from_text(std::string_view text) {
    if (text == "advice") {
        return ErrorDetail::ADVICE;
    }
    if (text == "assertion") {
        return ErrorDetail::ASSERTION;
    }
    if (text == "assertion_consumer_service") {
        return ErrorDetail::ASSERTION_CONSUMER_SERVICE;
    }
    if (text == "assertion_issuer") {
        return ErrorDetail::ASSERTION_ISSUER;
    }
    if (text == "attribute") {
        return ErrorDetail::ATTRIBUTE;
    }
    if (text == "attribute_statement") {
        return ErrorDetail::ATTRIBUTE_STATEMENT;
    }
    if (text == "attribute_value") {
        return ErrorDetail::ATTRIBUTE_VALUE;
    }
    if (text == "authn_context") {
        return ErrorDetail::AUTHN_CONTEXT;
    }
    if (text == "authn_request") {
        return ErrorDetail::AUTHN_REQUEST;
    }
    if (text == "authn_statement") {
        return ErrorDetail::AUTHN_STATEMENT;
    }
    if (text == "base64") {
        return ErrorDetail::BASE64;
    }
    if (text == "batch") {
        return ErrorDetail::BATCH;
    }
    if (text == "binding") {
        return ErrorDetail::BINDING;
    }
    if (text == "body_changed") {
        return ErrorDetail::BODY_CHANGED;
    }
    if (text == "body_hash") {
        return ErrorDetail::BODY_HASH;
    }
    if (text == "boolean") {
        return ErrorDetail::BOOLEAN;
    }
    if (text == "canonicalization") {
        return ErrorDetail::CANONICALIZATION;
    }
    if (text == "certificate") {
        return ErrorDetail::CERTIFICATE;
    }
    if (text == "comparison") {
        return ErrorDetail::COMPARISON;
    }
    if (text == "conditions") {
        return ErrorDetail::CONDITIONS;
    }
    if (text == "copy") {
        return ErrorDetail::COPY;
    }
    if (text == "decryption") {
        return ErrorDetail::DECRYPTION;
    }
    if (text == "deflate") {
        return ErrorDetail::DEFLATE;
    }
    if (text == "descriptor") {
        return ErrorDetail::DESCRIPTOR;
    }
    if (text == "descriptor_hash") {
        return ErrorDetail::DESCRIPTOR_HASH;
    }
    if (text == "descriptor_too_large") {
        return ErrorDetail::DESCRIPTOR_TOO_LARGE;
    }
    if (text == "digest") {
        return ErrorDetail::DIGEST;
    }
    if (text == "doctype") {
        return ErrorDetail::DOCTYPE;
    }
    if (text == "document_too_large") {
        return ErrorDetail::DOCUMENT_TOO_LARGE;
    }
    if (text == "duplicate_id") {
        return ErrorDetail::DUPLICATE_ID;
    }
    if (text == "duplicate_member") {
        return ErrorDetail::DUPLICATE_MEMBER;
    }
    if (text == "eidas") {
        return ErrorDetail::EIDAS;
    }
    if (text == "element") {
        return ErrorDetail::ELEMENT;
    }
    if (text == "encoding") {
        return ErrorDetail::ENCODING;
    }
    if (text == "encrypt") {
        return ErrorDetail::ENCRYPT;
    }
    if (text == "encrypted_depth") {
        return ErrorDetail::ENCRYPTED_DEPTH;
    }
    if (text == "encryption_context") {
        return ErrorDetail::ENCRYPTION_CONTEXT;
    }
    if (text == "endpoint") {
        return ErrorDetail::ENDPOINT;
    }
    if (text == "entity_id") {
        return ErrorDetail::ENTITY_ID;
    }
    if (text == "extensions") {
        return ErrorDetail::EXTENSIONS;
    }
    if (text == "force_authn") {
        return ErrorDetail::FORCE_AUTHN;
    }
    if (text == "force_authn_since") {
        return ErrorDetail::FORCE_AUTHN_SINCE;
    }
    if (text == "format") {
        return ErrorDetail::FORMAT;
    }
    if (text == "id") {
        return ErrorDetail::ID;
    }
    if (text == "idp_entry") {
        return ErrorDetail::IDP_ENTRY;
    }
    if (text == "inflate") {
        return ErrorDetail::INFLATE;
    }
    if (text == "inherit") {
        return ErrorDetail::INHERIT;
    }
    if (text == "invalid") {
        return ErrorDetail::INVALID;
    }
    if (text == "io") {
        return ErrorDetail::IO;
    }
    if (text == "is_passive") {
        return ErrorDetail::IS_PASSIVE;
    }
    if (text == "is_required") {
        return ErrorDetail::IS_REQUIRED;
    }
    if (text == "issuer") {
        return ErrorDetail::ISSUER;
    }
    if (text == "json") {
        return ErrorDetail::JSON;
    }
    if (text == "json_depth") {
        return ErrorDetail::JSON_DEPTH;
    }
    if (text == "key") {
        return ErrorDetail::KEY;
    }
    if (text == "key_operations") {
        return ErrorDetail::KEY_OPERATIONS;
    }
    if (text == "key_use") {
        return ErrorDetail::KEY_USE;
    }
    if (text == "keys_manager") {
        return ErrorDetail::KEYS_MANAGER;
    }
    if (text == "logout_request") {
        return ErrorDetail::LOGOUT_REQUEST;
    }
    if (text == "logout_response") {
        return ErrorDetail::LOGOUT_RESPONSE;
    }
    if (text == "mdrpi") {
        return ErrorDetail::MDRPI;
    }
    if (text == "message_too_large") {
        return ErrorDetail::MESSAGE_TOO_LARGE;
    }
    if (text == "message_type") {
        return ErrorDetail::MESSAGE_TYPE;
    }
    if (text == "method") {
        return ErrorDetail::METHOD;
    }
    if (text == "method_not_found") {
        return ErrorDetail::METHOD_NOT_FOUND;
    }
    if (text == "missing") {
        return ErrorDetail::MISSING;
    }
    if (text == "missing_member") {
        return ErrorDetail::MISSING_MEMBER;
    }
    if (text == "missing_parameter") {
        return ErrorDetail::MISSING_PARAMETER;
    }
    if (text == "mode") {
        return ErrorDetail::MODE;
    }
    if (text == "name_id") {
        return ErrorDetail::NAME_ID;
    }
    if (text == "name_id_policy") {
        return ErrorDetail::NAME_ID_POLICY;
    }
    if (text == "namespace") {
        return ErrorDetail::NAMESPACE;
    }
    if (text == "namespace_too_long") {
        return ErrorDetail::NAMESPACE_TOO_LONG;
    }
    if (text == "no_assertion") {
        return ErrorDetail::NO_ASSERTION;
    }
    if (text == "no_id") {
        return ErrorDetail::NO_ID;
    }
    if (text == "no_issuer") {
        return ErrorDetail::NO_ISSUER;
    }
    if (text == "no_role") {
        return ErrorDetail::NO_ROLE;
    }
    if (text == "not_an_entity_descriptor") {
        return ErrorDetail::NOT_AN_ENTITY_DESCRIPTOR;
    }
    if (text == "not_an_entity_id") {
        return ErrorDetail::NOT_AN_ENTITY_ID;
    }
    if (text == "not_an_object") {
        return ErrorDetail::NOT_AN_OBJECT;
    }
    if (text == "not_expected") {
        return ErrorDetail::NOT_EXPECTED;
    }
    if (text == "not_json") {
        return ErrorDetail::NOT_JSON;
    }
    if (text == "not_permitted") {
        return ErrorDetail::NOT_PERMITTED;
    }
    if (text == "not_signed") {
        return ErrorDetail::NOT_SIGNED;
    }
    if (text == "not_verified") {
        return ErrorDetail::NOT_VERIFIED;
    }
    if (text == "not_xml") {
        return ErrorDetail::NOT_XML;
    }
    if (text == "number") {
        return ErrorDetail::NUMBER;
    }
    if (text == "out_of_memory") {
        return ErrorDetail::OUT_OF_MEMORY;
    }
    if (text == "out_of_range") {
        return ErrorDetail::OUT_OF_RANGE;
    }
    if (text == "own_message") {
        return ErrorDetail::OWN_MESSAGE;
    }
    if (text == "own_signature") {
        return ErrorDetail::OWN_SIGNATURE;
    }
    if (text == "parser") {
        return ErrorDetail::PARSER;
    }
    if (text == "parser_limit") {
        return ErrorDetail::PARSER_LIMIT;
    }
    if (text == "profile") {
        return ErrorDetail::PROFILE;
    }
    if (text == "proxy_restriction") {
        return ErrorDetail::PROXY_RESTRICTION;
    }
    if (text == "query") {
        return ErrorDetail::QUERY;
    }
    if (text == "random") {
        return ErrorDetail::RANDOM;
    }
    if (text == "read") {
        return ErrorDetail::READ;
    }
    if (text == "recipient") {
        return ErrorDetail::RECIPIENT;
    }
    if (text == "redirect") {
        return ErrorDetail::REDIRECT;
    }
    if (text == "relay_state") {
        return ErrorDetail::RELAY_STATE;
    }
    if (text == "replay") {
        return ErrorDetail::REPLAY;
    }
    if (text == "replay_entries") {
        return ErrorDetail::REPLAY_ENTRIES;
    }
    if (text == "request_too_large") {
        return ErrorDetail::REQUEST_TOO_LARGE;
    }
    if (text == "requested_attributes") {
        return ErrorDetail::REQUESTED_ATTRIBUTES;
    }
    if (text == "requested_authn_context") {
        return ErrorDetail::REQUESTED_AUTHN_CONTEXT;
    }
    if (text == "required_attributes") {
        return ErrorDetail::REQUIRED_ATTRIBUTES;
    }
    if (text == "response") {
        return ErrorDetail::RESPONSE;
    }
    if (text == "response_too_large") {
        return ErrorDetail::RESPONSE_TOO_LARGE;
    }
    if (text == "role") {
        return ErrorDetail::ROLE;
    }
    if (text == "root") {
        return ErrorDetail::ROOT;
    }
    if (text == "schema") {
        return ErrorDetail::SCHEMA;
    }
    if (text == "scoping") {
        return ErrorDetail::SCOPING;
    }
    if (text == "serialize") {
        return ErrorDetail::SERIALIZE;
    }
    if (text == "session_index") {
        return ErrorDetail::SESSION_INDEX;
    }
    if (text == "sign") {
        return ErrorDetail::SIGN;
    }
    if (text == "signature_context") {
        return ErrorDetail::SIGNATURE_CONTEXT;
    }
    if (text == "signed_depth") {
        return ErrorDetail::SIGNED_DEPTH;
    }
    if (text == "signing_key") {
        return ErrorDetail::SIGNING_KEY;
    }
    if (text == "sp_type") {
        return ErrorDetail::SP_TYPE;
    }
    if (text == "status") {
        return ErrorDetail::STATUS;
    }
    if (text == "subject") {
        return ErrorDetail::SUBJECT;
    }
    if (text == "subject_confirmation") {
        return ErrorDetail::SUBJECT_CONFIRMATION;
    }
    if (text == "subject_locality") {
        return ErrorDetail::SUBJECT_LOCALITY;
    }
    if (text == "text") {
        return ErrorDetail::TEXT;
    }
    if (text == "time") {
        return ErrorDetail::TIME;
    }
    if (text == "too_deep") {
        return ErrorDetail::TOO_DEEP;
    }
    if (text == "too_many_attributes") {
        return ErrorDetail::TOO_MANY_ATTRIBUTES;
    }
    if (text == "too_many_elements") {
        return ErrorDetail::TOO_MANY_ELEMENTS;
    }
    if (text == "too_many_encrypted") {
        return ErrorDetail::TOO_MANY_ENCRYPTED;
    }
    if (text == "too_many_namespaces") {
        return ErrorDetail::TOO_MANY_NAMESPACES;
    }
    if (text == "too_many_signatures") {
        return ErrorDetail::TOO_MANY_SIGNATURES;
    }
    if (text == "two_issuers") {
        return ErrorDetail::TWO_ISSUERS;
    }
    if (text == "two_signatures") {
        return ErrorDetail::TWO_SIGNATURES;
    }
    if (text == "unknown_member") {
        return ErrorDetail::UNKNOWN_MEMBER;
    }
    if (text == "unknown_parameter") {
        return ErrorDetail::UNKNOWN_PARAMETER;
    }
    if (text == "valid_until") {
        return ErrorDetail::VALID_UNTIL;
    }
    if (text == "version") {
        return ErrorDetail::VERSION;
    }
    if (text == "wrong_reference") {
        return ErrorDetail::WRONG_REFERENCE;
    }
    if (text == "wrong_type") {
        return ErrorDetail::WRONG_TYPE;
    }
    if (text == "xml_character") {
        return ErrorDetail::XML_CHARACTER;
    }
    if (text == "xml_id") {
        return ErrorDetail::XML_ID;
    }
    return std::nullopt;
}

ErrorCode error_code(ErrorReason reason) {
    switch (reason) {
    case ErrorReason::PARSE_ERROR:
        return ErrorCode::PARSE_ERROR;
    case ErrorReason::INVALID_REQUEST:
        return ErrorCode::INVALID_REQUEST;
    case ErrorReason::METHOD_NOT_FOUND:
        return ErrorCode::METHOD_NOT_FOUND;
    case ErrorReason::INVALID_PARAMS:
        return ErrorCode::INVALID_PARAMS;
    case ErrorReason::INTERNAL_ERROR:
        return ErrorCode::INTERNAL_ERROR;
    case ErrorReason::LIMIT:
        return ErrorCode::LIMIT;
    case ErrorReason::MALFORMED:
        return ErrorCode::MALFORMED;
    case ErrorReason::SIGNATURE:
        return ErrorCode::SIGNATURE;
    case ErrorReason::METADATA:
        return ErrorCode::METADATA;
    case ErrorReason::CONDITION:
        return ErrorCode::CONDITION;
    case ErrorReason::ISSUER:
        return ErrorCode::ISSUER;
    case ErrorReason::UNSUPPORTED:
        return ErrorCode::UNSUPPORTED;
    }
    return ErrorCode::INTERNAL_ERROR;
}
