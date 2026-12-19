// The tests of the refusal contract: the typed words of the error data, and their match
// with the OpenRPC document that the build puts in the executable.

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <yyjson.h>

#include "../embedded.hpp"
#include "../refusal.hpp"

// The member `name` of an object, or nullptr if the value is not an object or has no such
// member.
static const yyjson_val *member_of(const yyjson_val *value, const char *name) {
    if (!yyjson_is_obj(value)) {
        return nullptr;
    }
    return yyjson_obj_get(value, name);
}

// The words of the enum member `name` of the ErrorData schema, or an empty list.
static std::vector<std::string> enum_words(const yyjson_val *properties, const char *name) {
    std::vector<std::string> words;
    if (properties == nullptr) {
        return words;
    }
    const yyjson_val *property = member_of(properties, name);
    if (property == nullptr) {
        return words;
    }
    const yyjson_val *values = member_of(property, "enum");
    if (values == nullptr || !yyjson_is_arr(values)) {
        return words;
    }
    for (size_t index = 0; index < yyjson_arr_size(values); index++) {
        const yyjson_val *item = yyjson_arr_get(values, index);
        if (yyjson_is_str(item)) {
            words.emplace_back(yyjson_get_str(item), yyjson_get_len(item));
        }
    }
    return words;
}

// The properties of the ErrorData schema, or nullptr if the document has no such schema.
static const yyjson_val *error_properties(const yyjson_val *root) {
    const yyjson_val *components = member_of(root, "components");
    if (components == nullptr) {
        return nullptr;
    }
    const yyjson_val *schemas = member_of(components, "schemas");
    if (schemas == nullptr) {
        return nullptr;
    }
    const yyjson_val *error_data = member_of(schemas, "ErrorData");
    if (error_data == nullptr) {
        return nullptr;
    }
    return member_of(error_data, "properties");
}

// The words in order, for a comparison without an order.
static std::vector<std::string> sorted(std::vector<std::string> words) {
    std::sort(words.begin(), words.end());
    return words;
}

TEST_CASE("refusal contract") {
    struct ReasonWord {
        ErrorReason value;
        ErrorCode code;
        const char *word;
    };

    static const std::vector<ReasonWord> REASON_WORDS = {
        {ErrorReason::CONDITION, ErrorCode::CONDITION, "condition"},
        {ErrorReason::INTERNAL_ERROR, ErrorCode::INTERNAL_ERROR, "internal_error"},
        {ErrorReason::INVALID_PARAMS, ErrorCode::INVALID_PARAMS, "invalid_params"},
        {ErrorReason::INVALID_REQUEST, ErrorCode::INVALID_REQUEST, "invalid_request"},
        {ErrorReason::ISSUER, ErrorCode::ISSUER, "issuer"},
        {ErrorReason::LIMIT, ErrorCode::LIMIT, "limit"},
        {ErrorReason::MALFORMED, ErrorCode::MALFORMED, "malformed"},
        {ErrorReason::METADATA, ErrorCode::METADATA, "metadata"},
        {ErrorReason::METHOD_NOT_FOUND, ErrorCode::METHOD_NOT_FOUND, "method_not_found"},
        {ErrorReason::PARSE_ERROR, ErrorCode::PARSE_ERROR, "parse_error"},
        {ErrorReason::SIGNATURE, ErrorCode::SIGNATURE, "signature"},
        {ErrorReason::STATUS, ErrorCode::STATUS, "status"},
        {ErrorReason::UNSUPPORTED, ErrorCode::UNSUPPORTED, "unsupported"},
    };

    struct MetadataCauseWord {
        MetadataCause value;
        const char *word;
    };

    static const std::vector<MetadataCauseWord> METADATA_CAUSE_WORDS = {
        {MetadataCause::EXPIRED, "expired"},
        {MetadataCause::INVALID, "invalid"},
        {MetadataCause::MISSING, "missing"},
        {MetadataCause::NO_CERTIFICATE, "no_certificate"},
        {MetadataCause::NO_ENDPOINT, "no_endpoint"},
        {MetadataCause::NO_ROLE, "no_role"},
        {MetadataCause::SIGNATURE, "signature"},
        {MetadataCause::STALE, "stale"},
    };

    struct ConditionCheckWord {
        ConditionCheck value;
        const char *word;
    };

    static const std::vector<ConditionCheckWord> CONDITION_CHECK_WORDS = {
        {ConditionCheck::ASSERTION_CONSUMER_SERVICE, "assertion_consumer_service"},
        {ConditionCheck::AUDIENCE, "audience"},
        {ConditionCheck::AUTHN_CONTEXT, "authn_context"},
        {ConditionCheck::AUTHN_STATEMENT, "authn_statement"},
        {ConditionCheck::DESTINATION, "destination"},
        {ConditionCheck::ID, "id"},
        {ConditionCheck::IN_RESPONSE_TO, "in_response_to"},
        {ConditionCheck::NAME_ID_POLICY, "name_id_policy"},
        {ConditionCheck::PROFILE, "profile"},
        {ConditionCheck::REQUIRED_ATTRIBUTE, "required_attribute"},
        {ConditionCheck::RESTRICTIONS, "restrictions"},
        {ConditionCheck::SESSION_INDEX, "session_index"},
        {ConditionCheck::SUBJECT_CONFIRMATION, "subject_confirmation"},
        {ConditionCheck::TIME, "time"},
        {ConditionCheck::UNKNOWN_CONDITION, "unknown_condition"},
        {ConditionCheck::VALID_UNTIL, "valid_until"},
        {ConditionCheck::VERSION, "version"},
    };

    struct ErrorRuleWord {
        ErrorRule value;
        const char *word;
    };

    static const std::vector<ErrorRuleWord> ERROR_RULE_WORDS = {
        {ErrorRule::DESCRIPTOR_CERT_03, "descriptor-CERT-03"},
        {ErrorRule::DESCRIPTOR_ISSUE_01, "descriptor-ISSUE-01"},
        {ErrorRule::DESCRIPTOR_SELF_01, "descriptor-SELF-01"},
        {ErrorRule::EIDAS_2_4_2_REQUIRED_ATTRIBUTE, "eidas-2.4.2-required-attribute"},
        {ErrorRule::EIDAS_ALG_01, "eidas-ALG-01"},
        {ErrorRule::EIDAS_ATTR_01, "eidas-ATTR-01"},
        {ErrorRule::EIDAS_ATTR_02, "eidas-ATTR-02"},
        {ErrorRule::EIDAS_ATTR_03, "eidas-ATTR-03"},
        {ErrorRule::EIDAS_ENC_01, "eidas-ENC-01"},
        {ErrorRule::EIDAS_ENC_02, "eidas-ENC-02"},
        {ErrorRule::EIDAS_IDP_07, "eidas-IDP-07"},
        {ErrorRule::EIDAS_KEY_01, "eidas-KEY-01"},
        {ErrorRule::EIDAS_KEY_02, "eidas-KEY-02"},
        {ErrorRule::EIDAS_KEY_03, "eidas-KEY-03"},
        {ErrorRule::EIDAS_KEY_04, "eidas-KEY-04"},
        {ErrorRule::EIDAS_LOA_01, "eidas-LOA-01"},
        {ErrorRule::EIDAS_LOA_02, "eidas-LOA-02"},
        {ErrorRule::EIDAS_LOA_03, "eidas-LOA-03"},
        {ErrorRule::EIDAS_MD_01, "eidas-MD-01"},
        {ErrorRule::EIDAS_MD_02, "eidas-MD-02"},
        {ErrorRule::EIDAS_MD_03, "eidas-MD-03"},
        {ErrorRule::EIDAS_MD_04, "eidas-MD-04"},
        {ErrorRule::EIDAS_MD_05, "eidas-MD-05"},
        {ErrorRule::EIDAS_REQ_01, "eidas-REQ-01"},
        {ErrorRule::EIDAS_REQ_02, "eidas-REQ-02"},
        {ErrorRule::EIDAS_REQ_03, "eidas-REQ-03"},
        {ErrorRule::EIDAS_REQ_04, "eidas-REQ-04"},
        {ErrorRule::EIDAS_REQ_05, "eidas-REQ-05"},
        {ErrorRule::EIDAS_REQ_06, "eidas-REQ-06"},
        {ErrorRule::EIDAS_REQ_07, "eidas-REQ-07"},
        {ErrorRule::EIDAS_REQ_08, "eidas-REQ-08"},
        {ErrorRule::EIDAS_REQ_09, "eidas-REQ-09"},
        {ErrorRule::EIDAS_RESP_02, "eidas-RESP-02"},
        {ErrorRule::EIDAS_RESP_03, "eidas-RESP-03"},
        {ErrorRule::EIDAS_SIG_01, "eidas-SIG-01"},
        {ErrorRule::EIDAS_SIG_02, "eidas-SIG-02"},
        {ErrorRule::EIDAS_SIG_03, "eidas-SIG-03"},
        {ErrorRule::RESTRICTIONS_ALG_01, "restrictions-ALG-01"},
        {ErrorRule::RESTRICTIONS_ENC_01, "restrictions-ENC-01"},
        {ErrorRule::RESTRICTIONS_REQ_01, "restrictions-REQ-01"},
        {ErrorRule::RESTRICTIONS_RESP_01, "restrictions-RESP-01"},
        {ErrorRule::RESTRICTIONS_SIG_01, "restrictions-SIG-01"},
        {ErrorRule::SAML2INT_REQ_AUTHN_CONTEXT, "saml2int-REQ-AUTHN-CONTEXT"},
        {ErrorRule::SAML2INT_SDP_ALG01, "saml2int-SDP-ALG01"},
        {ErrorRule::SAML2INT_SDP_G01, "saml2int-SDP-G01"},
        {ErrorRule::SAML2INT_SDP_G02, "saml2int-SDP-G02"},
        {ErrorRule::SAML2INT_SDP_G03, "saml2int-SDP-G03"},
        {ErrorRule::SAML2INT_SDP_G04, "saml2int-SDP-G04"},
        {ErrorRule::SAML2INT_SDP_IDP04, "saml2int-SDP-IDP04"},
        {ErrorRule::SAML2INT_SDP_IDP05, "saml2int-SDP-IDP05"},
        {ErrorRule::SAML2INT_SDP_IDP07, "saml2int-SDP-IDP07"},
        {ErrorRule::SAML2INT_SDP_IDP08, "saml2int-SDP-IDP08"},
        {ErrorRule::SAML2INT_SDP_IDP09, "saml2int-SDP-IDP09"},
        {ErrorRule::SAML2INT_SDP_IDP10, "saml2int-SDP-IDP10"},
        {ErrorRule::SAML2INT_SDP_IDP11, "saml2int-SDP-IDP11"},
        {ErrorRule::SAML2INT_SDP_IDP11B, "saml2int-SDP-IDP11b"},
        {ErrorRule::SAML2INT_SDP_IDP12, "saml2int-SDP-IDP12"},
        {ErrorRule::SAML2INT_SDP_IDP14, "saml2int-SDP-IDP14"},
        {ErrorRule::SAML2INT_SDP_IDP18, "saml2int-SDP-IDP18"},
        {ErrorRule::SAML2INT_SDP_IDP24, "saml2int-SDP-IDP24"},
        {ErrorRule::SAML2INT_SDP_MD02, "saml2int-SDP-MD02"},
        {ErrorRule::SAML2INT_SDP_MD03, "saml2int-SDP-MD03"},
        {ErrorRule::SAML2INT_SDP_MD05, "saml2int-SDP-MD05"},
        {ErrorRule::SAML2INT_SDP_MD06, "saml2int-SDP-MD06"},
        {ErrorRule::SAML2INT_SDP_MD07, "saml2int-SDP-MD07"},
        {ErrorRule::SAML2INT_SDP_MD08, "saml2int-SDP-MD08"},
        {ErrorRule::SAML2INT_SDP_SP02, "saml2int-SDP-SP02"},
        {ErrorRule::SAML2INT_SDP_SP04, "saml2int-SDP-SP04"},
        {ErrorRule::SAML2INT_SDP_SP05, "saml2int-SDP-SP05"},
        {ErrorRule::SAML2INT_SDP_SP06, "saml2int-SDP-SP06"},
        {ErrorRule::SAML2INT_SDP_SP07, "saml2int-SDP-SP07"},
        {ErrorRule::SAML2INT_SDP_SP25, "saml2int-SDP-SP25"},
        {ErrorRule::SAML2INT_SIA_3_3, "saml2int-SIA-3.3"},
        {ErrorRule::SAML2INT_SIA_3_3_1, "saml2int-SIA-3.3.1"},
        {ErrorRule::SAML2INT_SIA_3_5, "saml2int-SIA-3.5"},
    };

    struct ErrorDetailWord {
        ErrorDetail value;
        const char *word;
    };

    static const std::vector<ErrorDetailWord> ERROR_DETAIL_WORDS = {
        {ErrorDetail::ADVICE, "advice"},
        {ErrorDetail::ASSERTION, "assertion"},
        {ErrorDetail::ASSERTION_CONSUMER_SERVICE, "assertion_consumer_service"},
        {ErrorDetail::ASSERTION_ISSUER, "assertion_issuer"},
        {ErrorDetail::ATTRIBUTE, "attribute"},
        {ErrorDetail::ATTRIBUTE_STATEMENT, "attribute_statement"},
        {ErrorDetail::ATTRIBUTE_VALUE, "attribute_value"},
        {ErrorDetail::AUDIENCES, "audiences"},
        {ErrorDetail::AUTHN_CONTEXT, "authn_context"},
        {ErrorDetail::AUTHN_REQUEST, "authn_request"},
        {ErrorDetail::AUTHN_STATEMENT, "authn_statement"},
        {ErrorDetail::BASE64, "base64"},
        {ErrorDetail::BATCH, "batch"},
        {ErrorDetail::BINDING, "binding"},
        {ErrorDetail::BODY_CHANGED, "body_changed"},
        {ErrorDetail::BODY_HASH, "body_hash"},
        {ErrorDetail::BOOLEAN, "boolean"},
        {ErrorDetail::CANONICALIZATION, "canonicalization"},
        {ErrorDetail::CERTIFICATE, "certificate"},
        {ErrorDetail::COMPARISON, "comparison"},
        {ErrorDetail::CONDITIONS, "conditions"},
        {ErrorDetail::COPY, "copy"},
        {ErrorDetail::DECRYPTION, "decryption"},
        {ErrorDetail::DEFLATE, "deflate"},
        {ErrorDetail::DESCRIPTOR, "descriptor"},
        {ErrorDetail::DESCRIPTOR_HASH, "descriptor_hash"},
        {ErrorDetail::DESCRIPTOR_TOO_LARGE, "descriptor_too_large"},
        {ErrorDetail::DIGEST, "digest"},
        {ErrorDetail::DOCTYPE, "doctype"},
        {ErrorDetail::DOCUMENT_TOO_LARGE, "document_too_large"},
        {ErrorDetail::DUPLICATE_ID, "duplicate_id"},
        {ErrorDetail::DUPLICATE_MEMBER, "duplicate_member"},
        {ErrorDetail::EIDAS, "eidas"},
        {ErrorDetail::ELEMENT, "element"},
        {ErrorDetail::ENCODING, "encoding"},
        {ErrorDetail::ENCRYPT, "encrypt"},
        {ErrorDetail::ENCRYPTED_DEPTH, "encrypted_depth"},
        {ErrorDetail::ENCRYPTION_CONTEXT, "encryption_context"},
        {ErrorDetail::ENDPOINT, "endpoint"},
        {ErrorDetail::ENTITY_ID, "entity_id"},
        {ErrorDetail::EXTENSIONS, "extensions"},
        {ErrorDetail::FORCE_AUTHN, "force_authn"},
        {ErrorDetail::FORCE_AUTHN_SINCE, "force_authn_since"},
        {ErrorDetail::FORMAT, "format"},
        {ErrorDetail::ID, "id"},
        {ErrorDetail::IDP_ENTRY, "idp_entry"},
        {ErrorDetail::INFLATE, "inflate"},
        {ErrorDetail::INHERIT, "inherit"},
        {ErrorDetail::INVALID, "invalid"},
        {ErrorDetail::IO, "io"},
        {ErrorDetail::ISSUER, "issuer"},
        {ErrorDetail::IS_PASSIVE, "is_passive"},
        {ErrorDetail::IS_REQUIRED, "is_required"},
        {ErrorDetail::JSON, "json"},
        {ErrorDetail::JSON_DEPTH, "json_depth"},
        {ErrorDetail::KEY, "key"},
        {ErrorDetail::KEYS_MANAGER, "keys_manager"},
        {ErrorDetail::KEY_OPERATIONS, "key_operations"},
        {ErrorDetail::KEY_USE, "key_use"},
        {ErrorDetail::LOGOUT_REQUEST, "logout_request"},
        {ErrorDetail::LOGOUT_RESPONSE, "logout_response"},
        {ErrorDetail::MDRPI, "mdrpi"},
        {ErrorDetail::MESSAGE_TOO_LARGE, "message_too_large"},
        {ErrorDetail::MESSAGE_TYPE, "message_type"},
        {ErrorDetail::METHOD, "method"},
        {ErrorDetail::METHOD_NOT_FOUND, "method_not_found"},
        {ErrorDetail::MISSING, "missing"},
        {ErrorDetail::MISSING_MEMBER, "missing_member"},
        {ErrorDetail::MISSING_PARAMETER, "missing_parameter"},
        {ErrorDetail::MODE, "mode"},
        {ErrorDetail::NAMESPACE, "namespace"},
        {ErrorDetail::NAMESPACE_TOO_LONG, "namespace_too_long"},
        {ErrorDetail::NAME_ID, "name_id"},
        {ErrorDetail::NAME_ID_POLICY, "name_id_policy"},
        {ErrorDetail::NOT_AN_ENTITY_DESCRIPTOR, "not_an_entity_descriptor"},
        {ErrorDetail::NOT_AN_ENTITY_ID, "not_an_entity_id"},
        {ErrorDetail::NOT_AN_OBJECT, "not_an_object"},
        {ErrorDetail::NOT_EXPECTED, "not_expected"},
        {ErrorDetail::NOT_JSON, "not_json"},
        {ErrorDetail::NOT_PERMITTED, "not_permitted"},
        {ErrorDetail::NOT_SIGNED, "not_signed"},
        {ErrorDetail::NOT_SUCCESS, "not_success"},
        {ErrorDetail::NOT_VERIFIED, "not_verified"},
        {ErrorDetail::NOT_XML, "not_xml"},
        {ErrorDetail::NO_ASSERTION, "no_assertion"},
        {ErrorDetail::NO_ID, "no_id"},
        {ErrorDetail::NO_ISSUER, "no_issuer"},
        {ErrorDetail::NO_ROLE, "no_role"},
        {ErrorDetail::NUMBER, "number"},
        {ErrorDetail::OUT_OF_MEMORY, "out_of_memory"},
        {ErrorDetail::OUT_OF_RANGE, "out_of_range"},
        {ErrorDetail::OWN_MESSAGE, "own_message"},
        {ErrorDetail::OWN_SIGNATURE, "own_signature"},
        {ErrorDetail::PARSER, "parser"},
        {ErrorDetail::PARSER_LIMIT, "parser_limit"},
        {ErrorDetail::PROFILE, "profile"},
        {ErrorDetail::PROXY_RESTRICTION, "proxy_restriction"},
        {ErrorDetail::QUERY, "query"},
        {ErrorDetail::RANDOM, "random"},
        {ErrorDetail::READ, "read"},
        {ErrorDetail::RECIPIENT, "recipient"},
        {ErrorDetail::REDIRECT, "redirect"},
        {ErrorDetail::RELAY_STATE, "relay_state"},
        {ErrorDetail::REPLAY, "replay"},
        {ErrorDetail::REPLAY_ENTRIES, "replay_entries"},
        {ErrorDetail::REQUESTED_ATTRIBUTES, "requested_attributes"},
        {ErrorDetail::REQUESTED_AUTHN_CONTEXT, "requested_authn_context"},
        {ErrorDetail::REQUEST_TOO_LARGE, "request_too_large"},
        {ErrorDetail::REQUIRED_ATTRIBUTES, "required_attributes"},
        {ErrorDetail::RESPONSE, "response"},
        {ErrorDetail::RESPONSE_TOO_LARGE, "response_too_large"},
        {ErrorDetail::ROLE, "role"},
        {ErrorDetail::ROOT, "root"},
        {ErrorDetail::SCHEMA, "schema"},
        {ErrorDetail::SCOPING, "scoping"},
        {ErrorDetail::SERIALIZE, "serialize"},
        {ErrorDetail::SESSION_INDEX, "session_index"},
        {ErrorDetail::SIGN, "sign"},
        {ErrorDetail::SIGNATURE_CONTEXT, "signature_context"},
        {ErrorDetail::SIGNED_DEPTH, "signed_depth"},
        {ErrorDetail::SIGNING_KEY, "signing_key"},
        {ErrorDetail::SP_TYPE, "sp_type"},
        {ErrorDetail::STATUS, "status"},
        {ErrorDetail::SUBJECT, "subject"},
        {ErrorDetail::SUBJECT_CONFIRMATION, "subject_confirmation"},
        {ErrorDetail::SUBJECT_LOCALITY, "subject_locality"},
        {ErrorDetail::TEXT, "text"},
        {ErrorDetail::TIME, "time"},
        {ErrorDetail::TOO_DEEP, "too_deep"},
        {ErrorDetail::TOO_MANY_ATTRIBUTES, "too_many_attributes"},
        {ErrorDetail::TOO_MANY_ELEMENTS, "too_many_elements"},
        {ErrorDetail::TOO_MANY_ENCRYPTED, "too_many_encrypted"},
        {ErrorDetail::TOO_MANY_NAMESPACES, "too_many_namespaces"},
        {ErrorDetail::TOO_MANY_SIGNATURES, "too_many_signatures"},
        {ErrorDetail::TWO_ISSUERS, "two_issuers"},
        {ErrorDetail::TWO_SIGNATURES, "two_signatures"},
        {ErrorDetail::UNKNOWN_MEMBER, "unknown_member"},
        {ErrorDetail::UNKNOWN_PARAMETER, "unknown_parameter"},
        {ErrorDetail::VALID_UNTIL, "valid_until"},
        {ErrorDetail::VERSION, "version"},
        {ErrorDetail::WRONG_REFERENCE, "wrong_reference"},
        {ErrorDetail::WRONG_TYPE, "wrong_type"},
        {ErrorDetail::XML_CHARACTER, "xml_character"},
        {ErrorDetail::XML_ID, "xml_id"},
    };
    SUBCASE("refusal contract words") {

        for (const ReasonWord &row : REASON_WORDS) {
            CHECK_EQ(std::string(error_reason_text(row.value)), std::string(row.word));
            CHECK_EQ(static_cast<int32_t>(error_code(row.value)), static_cast<int32_t>(row.code));
        }
        for (const MetadataCauseWord &row : METADATA_CAUSE_WORDS) {
            CHECK_EQ(std::string(metadata_cause_text(row.value)), std::string(row.word));
        }
        for (const ConditionCheckWord &row : CONDITION_CHECK_WORDS) {
            CHECK_EQ(std::string(condition_check_text(row.value)), std::string(row.word));
        }
        for (const ErrorRuleWord &row : ERROR_RULE_WORDS) {
            CHECK_EQ(std::string(error_rule_text(row.value)), std::string(row.word));
        }
        for (const ErrorDetailWord &row : ERROR_DETAIL_WORDS) {
            CHECK_EQ(std::string(error_detail_text(row.value)), std::string(row.word));
        }
    }

    SUBCASE("refusal words match OpenRPC") {

        const std::string_view bytes = openrpc_bytes();
        yyjson_doc *document = yyjson_read(bytes.data(), bytes.size(), 0);
        CHECK(document != nullptr);
        if (document != nullptr) {
            const yyjson_val *properties = error_properties(yyjson_doc_get_root(document));
            CHECK(properties != nullptr);
            if (properties != nullptr) {
                std::vector<std::string> reasons;
                for (const ReasonWord &row : REASON_WORDS) {
                    reasons.push_back(row.word);
                }
                std::vector<std::string> causes;
                for (const MetadataCauseWord &row : METADATA_CAUSE_WORDS) {
                    causes.push_back(row.word);
                }
                std::vector<std::string> checks;
                for (const ConditionCheckWord &row : CONDITION_CHECK_WORDS) {
                    checks.push_back(row.word);
                }
                CHECK_EQ(sorted(enum_words(properties, "reason")), sorted(reasons));
                CHECK_EQ(sorted(enum_words(properties, "cause")), sorted(causes));
                CHECK_EQ(sorted(enum_words(properties, "check")), sorted(checks));
            }
            yyjson_doc_free(document);
        }
    }
}
