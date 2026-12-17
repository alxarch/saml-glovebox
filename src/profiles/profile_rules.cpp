#include "profile_rules.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "../descriptor.hpp"
#include "../keys.hpp"
#include "../limits.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"
#include "../times.hpp"
#include "../types.hpp"
#include "../verify.hpp"
#include "../xml/xml.hpp"

namespace profiles {

// The limits and the rule IDs for the key of one certificate.
struct CertificateRule {
    int32_t rsa_bits;
    int32_t ec_bits;
    bool named_curve;
    ErrorRule rsa_rule;
    ErrorRule ec_rule;
};

// The rule set that a certificate check reports: start-time or peer metadata.
enum class CertificateRuleScope : std::uint8_t { START, PEER };

// One part of a SIA value: the unique ID or the scope.
enum class SiaPart : std::uint8_t { UNIQUE_ID, SCOPE };

constexpr std::size_t MAX_PROFILE_ENTITY_ID_BYTES = 256;
constexpr std::size_t MAX_PROFILE_VALUE_BYTES = 256;
constexpr char ATTRNAME_URI[] = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";
constexpr char NAMEID_TRANSIENT[] = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
constexpr char SUBJECT_ID[] = "urn:oasis:names:tc:SAML:attribute:subject-id";
constexpr char PAIRWISE_ID[] = "urn:oasis:names:tc:SAML:attribute:pairwise-id";
constexpr char XSD_NAMESPACE[] = "http://www.w3.org/2001/XMLSchema";
constexpr char EIDAS_NOT_NOTIFIED_LOA_PREFIX[] = "http://eidas.europa.eu/NotNotified/LoA/";
constexpr char EIDAS_NATURAL_PERSON_PREFIX[] = "http://eidas.europa.eu/attributes/naturalperson/";
constexpr char EIDAS_LEGAL_PERSON_PREFIX[] = "http://eidas.europa.eu/attributes/legalperson/";
constexpr char EIDAS_PERSON_IDENTIFIER[] =
    "http://eidas.europa.eu/attributes/naturalperson/PersonIdentifier";
constexpr char EIDAS_CURRENT_FAMILY_NAME[] =
    "http://eidas.europa.eu/attributes/naturalperson/CurrentFamilyName";
constexpr char EIDAS_CURRENT_GIVEN_NAME[] =
    "http://eidas.europa.eu/attributes/naturalperson/CurrentGivenName";
constexpr char EIDAS_DATE_OF_BIRTH[] =
    "http://eidas.europa.eu/attributes/naturalperson/DateOfBirth";

static std::optional<int64_t> loa_rank(std::string_view class_ref) {
    if (class_ref == "http://eidas.europa.eu/LoA/low") {
        return 0;
    }
    if (class_ref == "http://eidas.europa.eu/LoA/substantial") {
        return 1;
    }
    if (class_ref == "http://eidas.europa.eu/LoA/high") {
        return 2;
    }
    return std::nullopt;
}

static bool named(const Selection &selection, Profile profile) {
    if (selection.default_profile == profile) {
        return true;
    }
    for (const auto &[entity_id, peer] : selection.peers) {
        (void)entity_id;
        if (peer == profile) {
            return true;
        }
    }
    return false;
}

static bool absolute_uri(std::string_view text) {
    if (text.empty() || text.size() > MAX_PROFILE_ENTITY_ID_BYTES) {
        return false;
    }
    std::size_t colon = text.find(':');
    if (colon == std::string_view::npos || colon == 0) {
        return false;
    }
    for (std::size_t i = 0; i < colon; i++) {
        char character = text[i];
        bool letter =
            (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
        bool digit = character >= '0' && character <= '9';
        bool scheme = character == '+' || character == '-' || character == '.';
        if ((i == 0 && !letter) || (!letter && !digit && !scheme)) {
            return false;
        }
    }
    return true;
}

static void check_certificate_size(const Certificate &certificate, const CertificateRule &rule,
                                   CertificateRuleScope scope) {
    Pkey key = certificate_public_key(certificate);
    int32_t type = key == nullptr ? 0 : EVP_PKEY_get_base_id(key.get());
    int32_t bits = key == nullptr ? 0 : EVP_PKEY_get_bits(key.get());
    if (type == EVP_PKEY_RSA && bits >= rule.rsa_bits) {
        return;
    }
    if (type == EVP_PKEY_EC && bits >= rule.ec_bits &&
        (!rule.named_curve || certificate_suits_ecdh(certificate))) {
        return;
    }
    const ErrorRule failed_rule = type == EVP_PKEY_EC ? rule.ec_rule : rule.rsa_rule;
    const std::string message = "a certificate has a key that is too weak or of a wrong type";
    if (scope == CertificateRuleScope::START) {
        throw StartError{std::string(error_rule_text(failed_rule)) + ": " + message};
    }
    throw Refusal{
        .reason = ErrorReason::METADATA,
        .detail = MetadataCause::INVALID,
        .message = message,
        .rule = failed_rule,
        .data = MetadataErrorData{.cause = MetadataCause::INVALID, .entity = "", .path = ""},
    };
}

static bool has_signing_certificate(const RoleDescriptor &entity) {
    for (const Certificate &certificate : entity.certificates) {
        if (certificate.for_signing && certificate.has_key) {
            return true;
        }
    }
    return false;
}

static bool has_encryption_certificate(const RoleDescriptor &entity) {
    for (const Certificate &certificate : entity.certificates) {
        if (certificate.for_encryption && certificate.has_key) {
            return true;
        }
    }
    return false;
}

static bool has_peer_signing_certificate(const RoleDescriptor &entity) {
    for (const Certificate &certificate : entity.certificates) {
        if (certificate.for_signing) {
            return true;
        }
    }
    return false;
}

static bool has_peer_encryption_certificate(const RoleDescriptor &entity) {
    for (const Certificate &certificate : entity.certificates) {
        if (certificate.for_encryption) {
            return true;
        }
    }
    return false;
}

static void check_local_metadata(const RoleDescriptor &entity, const CertificateRule &rule) {
    for (const Certificate &certificate : entity.certificates) {
        check_certificate_size(certificate, rule, CertificateRuleScope::START);
    }
    if (entity.role == Role::IDP && !has_signing_certificate(entity)) {
        throw StartError{"saml2int-SDP-MD08: an idp descriptor must have a signing key"};
    }
    if (entity.role == Role::SP && !has_encryption_certificate(entity)) {
        throw StartError{"saml2int-SDP-MD08: an sp descriptor must have an encryption certificate"};
    }
}

static void check_peer_keys(const RoleDescriptor &role, const std::string &entity,
                            const std::string &path, Profile profile) {
    CertificateRule rule = {
        .rsa_bits = MIN_RSA_BITS,
        .ec_bits = MIN_EC_BITS,
        .named_curve = false,
        .rsa_rule = ErrorRule::SAML2INT_SDP_MD06,
        .ec_rule = ErrorRule::SAML2INT_SDP_MD07,
    };
    if (profile == Profile::EIDAS) {
        rule.rsa_bits = MIN_EIDAS_RSA_BITS;
        rule.named_curve = true;
        rule.rsa_rule = ErrorRule::EIDAS_KEY_01;
        rule.ec_rule = ErrorRule::EIDAS_KEY_02;
    }
    for (const Certificate &certificate : role.certificates) {
        try {
            check_certificate_size(certificate, rule, CertificateRuleScope::PEER);
        } catch (const Refusal &refusal) {
            if (!refusal.rule.has_value()) {
                throw;
            }
            throw Refusal{
                .reason = ErrorReason::METADATA,
                .detail = MetadataCause::INVALID,
                .message = refusal.message,
                .rule = refusal.rule,
                .data = MetadataErrorData{.cause = MetadataCause::INVALID,
                                          .entity = entity,
                                          .path = path},
            };
        }
    }
    const ErrorRule signing_rule =
        profile == Profile::EIDAS ? ErrorRule::EIDAS_KEY_01 : ErrorRule::SAML2INT_SDP_MD08;
    const ErrorRule encryption_rule =
        profile == Profile::EIDAS ? ErrorRule::EIDAS_KEY_02 : ErrorRule::SAML2INT_SDP_MD08;
    if (role.role == Role::IDP && !has_peer_signing_certificate(role)) {
        throw Refusal{
            .reason = ErrorReason::METADATA,
            .detail = MetadataCause::INVALID,
            .message = "the idp metadata has no signing certificate",
            .rule = signing_rule,
            .data =
                MetadataErrorData{.cause = MetadataCause::INVALID, .entity = entity, .path = path},
        };
    }
    if (role.role == Role::SP && !has_peer_encryption_certificate(role)) {
        throw Refusal{
            .reason = ErrorReason::METADATA,
            .detail = MetadataCause::INVALID,
            .message = "the sp metadata has no encryption certificate",
            .rule = encryption_rule,
            .data =
                MetadataErrorData{.cause = MetadataCause::INVALID, .entity = entity, .path = path},
        };
    }
}

// The text of an attribute value that SIA permits: a text value, or a value typed
// xs:string. Returns false for another shape.
static bool sia_text(const AttributeValue &value, std::string &text) {
    if (const AttributeText *item = std::get_if<AttributeText>(&value)) {
        text = item->text;
        return true;
    }
    if (const AttributeTyped *item = std::get_if<AttributeTyped>(&value)) {
        if (item->type.namespace_uri != XSD_NAMESPACE || item->type.name != "string") {
            return false;
        }
        text = item->text;
        return true;
    }
    return false;
}

// One part of a SIA value: the unique ID before "@", or the scope after it.
static bool sia_part(std::string_view text, SiaPart part) {
    const bool scope = part == SiaPart::SCOPE;
    if (text.empty() || text.size() > 127) {
        return false;
    }
    auto alphanumeric = [](char character) {
        return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
               (character >= '0' && character <= '9');
    };
    if (!alphanumeric(text[0])) {
        return false;
    }
    for (char character : text) {
        bool permitted = alphanumeric(character) || character == '-' ||
                         (scope ? character == '.' : character == '=');
        if (!permitted) {
            return false;
        }
    }
    return true;
}

// True if a subject-id or pairwise-id value has the SIA syntax uniqueID@scope.
static bool sia_value_is_valid(const std::string &value) {
    std::size_t at = value.find('@');
    if (at == std::string::npos || value.find('@', at + 1) != std::string::npos) {
        return false;
    }
    std::string_view text(value);
    return sia_part(text.substr(0, at), SiaPart::UNIQUE_ID) &&
           sia_part(text.substr(at + 1), SiaPart::SCOPE);
}

static void check_saml2int_entity(const RoleDescriptor &entity) {
    if (!absolute_uri(entity.entity_id)) {
        throw StartError{"saml2int-SDP-G04: the entityID must be an absolute URI of at most 256 "
                         "bytes"};
    }
    if (entity.key_descriptors_without_x509 != 0) {
        throw StartError{"saml2int-SDP-MD05: a KeyDescriptor must have an X509Certificate"};
    }
    check_local_metadata(entity, {
                                     .rsa_bits = MIN_RSA_BITS,
                                     .ec_bits = MIN_EC_BITS,
                                     .named_curve = false,
                                     .rsa_rule = ErrorRule::SAML2INT_SDP_MD06,
                                     .ec_rule = ErrorRule::SAML2INT_SDP_MD07,
                                 });
    if (entity.role == Role::IDP && (entity.scopes.empty() || entity.scope_regexp)) {
        throw StartError{
            "saml2int-SDP-IDP14: an idp descriptor must have a shibmd:Scope without regexp"};
    }
}

static void check_saml2int_start(const Settings &settings, const RoleDescriptor &entity) {
    if (settings.clock_skew_seconds < 180 || settings.clock_skew_seconds > 300) {
        throw StartError{"saml2int-SDP-G01: checks.clock_skew_seconds must be 180 to 300"};
    }
    if (!settings.metadata_require_valid_until) {
        throw StartError{"saml2int-SDP-MD03: metadata.require_valid_until must be true"};
    }
    if (settings.signature_rsa_padding != RsaPadding::PKCS1) {
        throw StartError{"saml2int-SDP-ALG01: signature.rsa_padding must be pkcs1"};
    }
    if (entity.role == Role::IDP) {
        if (settings.response_signing == ResponseSign::ASSERTIONS) {
            throw StartError{"saml2int-SDP-IDP09: response.signing must be response or both"};
        }
        if (settings.response_encryption != EncryptAssertions::REQUIRED) {
            throw StartError{"saml2int-SDP-IDP11: response.encryption must be required"};
        }
        if (settings.response_encryption_algorithm != DataEncryption::AES128_GCM &&
            settings.response_encryption_algorithm != DataEncryption::AES256_GCM) {
            throw StartError{
                "saml2int-SDP-ALG01: response.encryption_algorithm must be aes128-gcm or "
                "aes256-gcm"};
        }
        if (settings.response_key_transport != KeyTransportAlgorithm::RSA_OAEP_MGF1P) {
            throw StartError{"saml2int-SDP-ALG01: response.key_transport must be rsa-oaep-mgf1p"};
        }
    }
    check_saml2int_entity(entity);
}

static void check_eidas_entity(const RoleDescriptor &entity) {
    if (entity.role == Role::SP && !entity.authn_requests_signed) {
        throw StartError{"eidas-REQ-01: an sp descriptor must have AuthnRequestsSigned true"};
    }
    if (entity.role == Role::IDP && !entity.want_authn_requests_signed) {
        throw StartError{"eidas-REQ-01: an idp descriptor must have WantAuthnRequestsSigned true"};
    }
    if (entity.key_descriptors_without_use != 0) {
        throw StartError{"eidas-MD-02: every KeyDescriptor must have a use"};
    }
    for (const Certificate &certificate : entity.certificates) {
        if (certificate.for_signing && certificate.for_encryption) {
            throw StartError{"eidas-MD-03: the signing and encryption keys must be different"};
        }
    }
    if (!std::string_view(entity.entity_id).starts_with("https://")) {
        throw StartError{"eidas-MD-04: the entityID must be an HTTPS URL"};
    }
    if (!entity.node_country.has_value()) {
        throw StartError{"eidas-MD-05: the local metadata must have eidas:NodeCountry"};
    }
    if (signing_key_is_rsa(entity) && !signing_key_suits_pss(entity)) {
        throw StartError{"eidas-SIG-02: the RSA signing key must be at least 3072 bits"};
    }
    for (const Certificate &certificate : entity.certificates) {
        check_certificate_size(certificate,
                               {
                                   .rsa_bits = MIN_EIDAS_RSA_BITS,
                                   .ec_bits = MIN_EC_BITS,
                                   .named_curve = true,
                                   .rsa_rule = ErrorRule::EIDAS_KEY_01,
                                   .ec_rule = ErrorRule::EIDAS_KEY_02,
                               },
                               CertificateRuleScope::START);
        Pkey key = certificate_public_key(certificate);
        if (key != nullptr && EVP_PKEY_get_base_id(key.get()) == EVP_PKEY_EC &&
            EVP_PKEY_get_bits(key.get()) < 384) {
            throw StartError{
                "eidas-KEY-04: a local EC key must be P-384 or P-521; P-256 is inbound only"};
        }
    }
    if (entity.role == Role::SP && !has_encryption_certificate(entity)) {
        throw StartError{"eidas-KEY-02: an sp descriptor must have an encryption certificate"};
    }
    if (entity.role == Role::IDP && !has_signing_certificate(entity)) {
        throw StartError{"eidas-SIG-03: an idp descriptor must have a signing key"};
    }
}

static void check_eidas_start(const Settings &settings, const RoleDescriptor &entity) {
    if (!settings.metadata_require_valid_until) {
        throw StartError{"eidas-MD-01: metadata.require_valid_until must be true"};
    }
    if (entity.role == Role::IDP) {
        if (settings.response_signing == ResponseSign::ASSERTIONS) {
            throw StartError{"eidas-SIG-01: response.signing must be response or both"};
        }
        if (settings.response_encryption != EncryptAssertions::REQUIRED) {
            throw StartError{"eidas-ENC-01: response.encryption must be required"};
        }
        if (settings.response_encryption_algorithm != DataEncryption::AES128_GCM &&
            settings.response_encryption_algorithm != DataEncryption::AES256_GCM) {
            throw StartError{"eidas-ENC-02: response.encryption_algorithm must be aes128-gcm or "
                             "aes256-gcm"};
        }
        if (settings.response_key_transport != KeyTransportAlgorithm::RSA_OAEP_SHA256 &&
            settings.response_key_transport != KeyTransportAlgorithm::ECDH_ES) {
            throw StartError{
                "eidas-KEY-03: response.key_transport must be rsa-oaep-sha256 or ecdh-es"};
        }
    }
    if (signing_key_is_rsa(entity) && settings.signature_rsa_padding != RsaPadding::PSS) {
        throw StartError{"eidas-SIG-02: signature.rsa_padding must be pss for an RSA key"};
    }
    check_eidas_entity(entity);
}

bool is_implemented(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
    case Profile::SAML2INT:
    case Profile::EIDAS:
        return true;
    }
    return false;
}

std::vector<ErrorRule> rule_ids(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
        return {};
    case Profile::SAML2INT:
        return {
            ErrorRule::SAML2INT_SDP_G01,           ErrorRule::SAML2INT_SDP_G02,
            ErrorRule::SAML2INT_SDP_G03,           ErrorRule::SAML2INT_SDP_G04,
            ErrorRule::SAML2INT_SDP_MD02,          ErrorRule::SAML2INT_SDP_MD03,
            ErrorRule::SAML2INT_SDP_MD05,          ErrorRule::SAML2INT_SDP_MD06,
            ErrorRule::SAML2INT_SDP_MD07,          ErrorRule::SAML2INT_SDP_MD08,
            ErrorRule::SAML2INT_SDP_IDP14,         ErrorRule::SAML2INT_SDP_ALG01,
            ErrorRule::SAML2INT_SDP_SP02,          ErrorRule::SAML2INT_SDP_SP04,
            ErrorRule::SAML2INT_SDP_SP05,          ErrorRule::SAML2INT_SDP_SP06,
            ErrorRule::SAML2INT_SDP_SP07,          ErrorRule::SAML2INT_SDP_IDP04,
            ErrorRule::SAML2INT_SDP_IDP05,         ErrorRule::SAML2INT_SDP_IDP08,
            ErrorRule::SAML2INT_SDP_IDP09,         ErrorRule::SAML2INT_SDP_IDP10,
            ErrorRule::SAML2INT_SDP_IDP11,         ErrorRule::SAML2INT_SDP_IDP11B,
            ErrorRule::SAML2INT_SDP_IDP12,         ErrorRule::SAML2INT_SDP_IDP18,
            ErrorRule::SAML2INT_SDP_IDP07,         ErrorRule::SAML2INT_SDP_SP25,
            ErrorRule::SAML2INT_SDP_IDP24,         ErrorRule::SAML2INT_SIA_3_3,
            ErrorRule::SAML2INT_SIA_3_3_1,         ErrorRule::SAML2INT_SIA_3_5,
            ErrorRule::SAML2INT_REQ_AUTHN_CONTEXT,
        };
    case Profile::EIDAS:
        return {
            ErrorRule::EIDAS_SIG_01,  ErrorRule::EIDAS_SIG_02,
            ErrorRule::EIDAS_SIG_03,  ErrorRule::EIDAS_ENC_01,
            ErrorRule::EIDAS_ENC_02,  ErrorRule::EIDAS_KEY_01,
            ErrorRule::EIDAS_KEY_02,  ErrorRule::EIDAS_KEY_03,
            ErrorRule::EIDAS_ALG_01,  ErrorRule::EIDAS_LOA_01,
            ErrorRule::EIDAS_LOA_02,  ErrorRule::EIDAS_LOA_03,
            ErrorRule::EIDAS_REQ_01,  ErrorRule::EIDAS_REQ_02,
            ErrorRule::EIDAS_REQ_03,  ErrorRule::EIDAS_REQ_04,
            ErrorRule::EIDAS_REQ_05,  ErrorRule::EIDAS_REQ_06,
            ErrorRule::EIDAS_REQ_07,  ErrorRule::EIDAS_REQ_08,
            ErrorRule::EIDAS_REQ_09,  ErrorRule::EIDAS_ATTR_01,
            ErrorRule::EIDAS_RESP_02, ErrorRule::EIDAS_RESP_03,
            ErrorRule::EIDAS_ATTR_02, ErrorRule::EIDAS_ATTR_03,
            ErrorRule::EIDAS_MD_01,   ErrorRule::EIDAS_MD_02,
            ErrorRule::EIDAS_MD_03,   ErrorRule::EIDAS_MD_04,
            ErrorRule::EIDAS_MD_05,   ErrorRule::EIDAS_KEY_04,
            ErrorRule::EIDAS_IDP_07,  ErrorRule::EIDAS_2_4_2_REQUIRED_ATTRIBUTE,
        };
    }
    return {};
}

bool logout_needs_session_index(Profile profile, Role requester_role) {
    switch (profile) {
    case Profile::WEB_SSO:
    case Profile::SAML2INT:
    case Profile::EIDAS:
        // The base conditional rule. A profile that diverges changes its own case.
        return requester_role == Role::SP;
    }
    return true; // fail closed for a profile that has no rule yet
}

void check_start(const Settings &settings, const RoleDescriptor &entity) {
    if (named(settings.profile, Profile::SAML2INT)) {
        check_saml2int_start(settings, entity);
    }
    if (named(settings.profile, Profile::EIDAS)) {
        check_eidas_start(settings, entity);
    }
}

void check_local_entity(Profile profile, const RoleDescriptor &entity) {
    switch (profile) {
    case Profile::WEB_SSO:
        return;
    case Profile::SAML2INT:
        check_saml2int_entity(entity);
        return;
    case Profile::EIDAS:
        check_eidas_entity(entity);
        return;
    }
}

void check_peer_metadata(const PeerMetadataInput &input) {
    const Profile profile = input.profile;
    const xml::Node root = input.root;
    const RoleDescriptor &role = input.role;
    const std::string &entity = input.entity;
    const std::string &path = input.path;
    if (profile == Profile::WEB_SSO) {
        return;
    }
    if (profile == Profile::SAML2INT) {
        std::string valid_until =
            root.attr("validUntil").transform(trim).transform(copy_text).value_or("");
        if (valid_until.empty()) {
            throw Refusal{
                .reason = ErrorReason::METADATA,
                .detail = MetadataCause::INVALID,
                .message = "the metadata file has no validUntil",
                .rule = ErrorRule::SAML2INT_SDP_MD03,
                .data = MetadataErrorData{.cause = MetadataCause::INVALID,
                                          .entity = entity,
                                          .path = path},
            };
        }
        if (role.key_descriptors_without_x509 != 0) {
            throw Refusal{
                .reason = ErrorReason::METADATA,
                .detail = MetadataCause::INVALID,
                .message = "a KeyDescriptor has no X509Certificate",
                .rule = ErrorRule::SAML2INT_SDP_MD05,
                .data = MetadataErrorData{.cause = MetadataCause::INVALID,
                                          .entity = entity,
                                          .path = path},
            };
        }
    }
    check_peer_keys(role, entity, path, profile);
}

// True if the role metadata passes the peer metadata rules of `profile`. Only the
// metadata error of a rule is false: an internal error is still a throw.
static bool peer_metadata_passes(Profile profile, xml::Node root, const RoleDescriptor &role) {
    try {
        check_peer_metadata({
            .profile = profile,
            .root = root,
            .role = role,
            .entity = "",
            .path = "",
        });
        return true;
    } catch (const Refusal &refusal) {
        const MetadataCause *cause = std::get_if<MetadataCause>(&refusal.detail);
        if (refusal.reason == ErrorReason::METADATA && cause != nullptr &&
            *cause == MetadataCause::INVALID) {
            return false;
        }
        throw;
    }
}

std::vector<Profile> peer_metadata_conformance(xml::Node root, const RoleDescriptor &role) {
    bool saml2int = peer_metadata_passes(Profile::SAML2INT, root, role);
    bool eidas = peer_metadata_passes(Profile::EIDAS, root, role);
    if (saml2int && eidas) {
        return {Profile::SAML2INT, Profile::EIDAS};
    }
    if (saml2int) {
        return {Profile::SAML2INT};
    }
    if (eidas) {
        return {Profile::EIDAS};
    }
    return {Profile::WEB_SSO};
}


// The force_authn_since requirement of a solicited request, or nullptr for an unsolicited
// request.
static const std::optional<std::string> *force_authn_since_of(const Requirement &requirement) {
    const Solicited *solicited = std::get_if<Solicited>(&requirement);
    if (solicited == nullptr) {
        return nullptr;
    }
    return &solicited->force_authn_since;
}

void check_response(Profile profile, const VerifiedMessage &message,
                    const Requirement &requirement) {
    if (profile == Profile::WEB_SSO) {
        return;
    }
    xml::Node root = xml::root_of(message.document.get());
    if (status_code(root) != STATUS_SUCCESS) {
        return;
    }
    if (!message.root_signed) {
        const ErrorRule rule =
            profile == Profile::SAML2INT ? ErrorRule::SAML2INT_SDP_IDP09 : ErrorRule::EIDAS_SIG_01;
        throw Refusal{
            .reason = ErrorReason::SIGNATURE,
            .detail = ErrorDetail::NOT_SIGNED,
            .message = "a success response needs a direct root signature",
            .rule = rule,
        };
    }
    if (profile == Profile::SAML2INT) {
        int64_t assertions = 0;
        for (xml::Node child : root.children()) {
            if (child.name() == xml::SAML.Assertion ||
                child.name() == xml::SAML.EncryptedAssertion) {
                assertions++;
            }
        }
        if (assertions != 1) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::PROFILE,
                .message = "a success response needs exactly one assertion",
                .rule = ErrorRule::SAML2INT_SDP_IDP10,
                .data = ConditionErrorData{.check = ConditionCheck::PROFILE},
            };
        }
    }
    for (xml::Node assertion : top_assertions(message)) {
        if (profile == Profile::SAML2INT) {
            if (assertion.count(xml::SAML.AuthnStatement) != 1 ||
                assertion.count(xml::SAML.AttributeStatement) > 1) {
                throw Refusal{
                    .reason = ErrorReason::CONDITION,
                    .detail = ConditionCheck::PROFILE,
                    .message = "an assertion needs exactly one AuthnStatement and at "
                               "most one AttributeStatement",
                    .rule = ErrorRule::SAML2INT_SDP_IDP10,
                    .data = ConditionErrorData{.check = ConditionCheck::PROFILE},
                };
            }
        }
        if (profile == Profile::EIDAS) {
            // eIDAS SAML Message Format 2.4.2: the Subject of an assertion has a NameID.
            bool has_name_id = false;
            for (xml::Node subject : assertion.children(xml::SAML.Subject)) {
                if (subject.count(xml::SAML.NameID) > 0) {
                    has_name_id = true;
                }
            }
            if (!has_name_id) {
                throw Refusal{
                    .reason = ErrorReason::CONDITION,
                    .detail = ConditionCheck::PROFILE,
                    .message = "an eIDAS assertion has no NameID",
                    .rule = ErrorRule::EIDAS_RESP_02,
                    .data = ConditionErrorData{.check = ConditionCheck::PROFILE},
                };
            }
        }
        if (assertion.parent().name() != xml::SAML.EncryptedAssertion) {
            const ErrorRule rule = profile == Profile::SAML2INT ? ErrorRule::SAML2INT_SDP_IDP11
                                                                : ErrorRule::EIDAS_ENC_01;
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::PROFILE,
                .message = "the assertion of a success response must be encrypted",
                .rule = rule,
                .data = ConditionErrorData{.check = ConditionCheck::PROFILE},
            };
        }
    }

    // saml2int SDP-IDP07: the caller can require a fresh authentication. The caller takes
    // the time from the `issue_instant` of the JSON result of its `authn_request.create`
    // call; it does not read the SAML XML. The process reads the AuthnInstant of the
    // response and compares it with that time.
    if (profile == Profile::SAML2INT || profile == Profile::EIDAS) {
        const ErrorRule rule =
            profile == Profile::SAML2INT ? ErrorRule::SAML2INT_SDP_IDP07 : ErrorRule::EIDAS_IDP_07;
        const std::optional<std::string> *since = force_authn_since_of(requirement);
        if (since != nullptr && since->has_value()) {
            std::optional<int64_t> boundary = parse_utc_time(since->value());
            if (!boundary.has_value()) {
                throw Refusal{
                    .reason = ErrorReason::INVALID_PARAMS,
                    .detail = ErrorDetail::FORCE_AUTHN_SINCE,
                    .message = "force_authn_since is not a time in UTC",
                };
            }
            for (xml::Node assertion : top_assertions(message)) {
                for (xml::Node statement : assertion.children(xml::SAML.AuthnStatement)) {
                    std::optional<int64_t> instant =
                        statement.attr("AuthnInstant").transform(trim).and_then(parse_utc_time);
                    if (!instant.has_value() || instant.value() < boundary.value()) {
                        throw Refusal{
                            .reason = ErrorReason::CONDITION,
                            .detail = ConditionCheck::PROFILE,
                            .message =
                                "an AuthnInstant is before the time that the request requires",
                            .rule = rule,
                            .data = ConditionErrorData{.check = ConditionCheck::PROFILE},
                        };
                    }
                }
            }
        }
    }
}

static bool is_eidas_natural_person(std::string_view name) {
    return name.starts_with(EIDAS_NATURAL_PERSON_PREFIX);
}

static bool is_eidas_legal_person(std::string_view name) {
    return name.starts_with(EIDAS_LEGAL_PERSON_PREFIX);
}

static bool has_required_eidas_attribute(const EidasRequest &request, std::string_view name) {
    for (const EidasRequestedAttribute &attribute : request.requested_attributes) {
        if (attribute.name == name) {
            return attribute.is_required;
        }
    }
    return false;
}

static void check_eidas_authn_request(const AuthnRequestCreateParams &params,
                                      const RoleDescriptor &local_entity) {
    const AuthnRequestDetails &options = params.options;
    if (!options.eidas.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::EIDAS,
            .message = "an eidas AuthnRequest needs the eidas member",
            .rule = ErrorRule::EIDAS_REQ_07,
        };
    }
    const EidasRequest &request = options.eidas.value();
    if (options.force_authn.has_value() && !options.force_authn.value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::FORCE_AUTHN,
            .message = "an eidas AuthnRequest has ForceAuthn true",
            .rule = ErrorRule::EIDAS_REQ_02,
        };
    }
    if (options.is_passive.has_value() && options.is_passive.value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::IS_PASSIVE,
            .message = "an eidas AuthnRequest has IsPassive false",
            .rule = ErrorRule::EIDAS_REQ_03,
        };
    }
    if (!options.requested_authn_context.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::REQUESTED_AUTHN_CONTEXT,
            .message = "an eidas AuthnRequest needs RequestedAuthnContext",
            .rule = ErrorRule::EIDAS_REQ_05,
        };
    }
    const RequestedAuthnContext &context = options.requested_authn_context.value();
    if (!context.decl_refs.empty() || context.class_refs.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::REQUESTED_AUTHN_CONTEXT,
            .message = "the eidas RequestedAuthnContext has class references",
            .rule = ErrorRule::EIDAS_REQ_05,
        };
    }
    Comparison comparison = context.comparison.value_or(Comparison::EXACT);
    if (comparison == Comparison::MINIMUM) {
        if (context.class_refs.size() != 1 || !loa_rank(context.class_refs[0]).has_value()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::REQUESTED_AUTHN_CONTEXT,
                .message = "a minimum eidas RequestedAuthnContext has one eIDAS LoA class",
                .rule = ErrorRule::EIDAS_REQ_05,
            };
        }
    } else if (comparison == Comparison::EXACT) {
        for (const std::string &reference : context.class_refs) {
            if (!std::string_view(reference).starts_with(EIDAS_NOT_NOTIFIED_LOA_PREFIX)) {
                throw Refusal{
                    .reason = ErrorReason::INVALID_PARAMS,
                    .detail = ErrorDetail::REQUESTED_AUTHN_CONTEXT,
                    .message = "an exact eidas RequestedAuthnContext uses NotNotified LoA classes",
                    .rule = ErrorRule::EIDAS_REQ_05,
                };
            }
        }
    } else {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::REQUESTED_AUTHN_CONTEXT,
            .message = "the eidas RequestedAuthnContext comparison is not known",
            .rule = ErrorRule::EIDAS_REQ_05,
        };
    }
    if (!options.name_id_policy.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::NAME_ID_POLICY,
            .message = "an eidas AuthnRequest needs NameIDPolicy",
            .rule = ErrorRule::EIDAS_REQ_06,
        };
    }
    for (const CallerElement &element : options.extensions) {
        if (element.namespace_uri == xml::NS_EIDAS) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::EXTENSIONS,
                .message = "the caller cannot give eIDAS extension elements",
                .rule = ErrorRule::EIDAS_REQ_09,
            };
        }
    }
    if (request.requested_attributes.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::REQUESTED_ATTRIBUTES,
            .message = "an eidas AuthnRequest requests at least one attribute",
            .rule = ErrorRule::EIDAS_REQ_08,
        };
    }
    bool natural = false;
    bool legal = false;
    for (const EidasRequestedAttribute &attribute : request.requested_attributes) {
        if (is_eidas_natural_person(attribute.name)) {
            natural = true;
        } else if (is_eidas_legal_person(attribute.name)) {
            legal = true;
        } else {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::REQUESTED_ATTRIBUTES,
                .message = "a requested attribute is not an eIDAS attribute",
                .rule = ErrorRule::EIDAS_REQ_08,
            };
        }
    }
    if (natural && legal) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::REQUESTED_ATTRIBUTES,
            .message = "a request does not mix natural and legal person attributes",
            .rule = ErrorRule::EIDAS_ATTR_01,
        };
    }
    if (natural) {
        for (const char *name : {EIDAS_PERSON_IDENTIFIER, EIDAS_CURRENT_FAMILY_NAME,
                                 EIDAS_CURRENT_GIVEN_NAME, EIDAS_DATE_OF_BIRTH}) {
            if (!has_required_eidas_attribute(request, name)) {
                throw Refusal{
                    .reason = ErrorReason::INVALID_PARAMS,
                    .detail = ErrorDetail::REQUESTED_ATTRIBUTES,
                    .message = "the mandatory natural person attributes are required",
                    .rule = ErrorRule::EIDAS_REQ_08,
                };
            }
        }
    }
    const std::optional<SpType> &metadata_type = local_entity.sp_type;
    if (metadata_type.has_value() && request.sp_type.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::SP_TYPE,
            .message = "the metadata and the request must not both give SPType",
            .rule = ErrorRule::EIDAS_REQ_07,
        };
    }
    if (!metadata_type.has_value() && !request.sp_type.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::SP_TYPE,
            .message = "the metadata or the request must give SPType",
            .rule = ErrorRule::EIDAS_REQ_07,
        };
    }
}

void check_authn_request_create(const AuthnRequestCreateParams &params, Profile profile,
                                Binding destination_binding, const RoleDescriptor &local_entity) {
    switch (profile) {
    case Profile::WEB_SSO:
        if (params.options.eidas.has_value()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::EIDAS,
                .message = "the eidas member is only for an eidas peer",
            };
        }
        return;
    case Profile::SAML2INT: {
        if (params.options.eidas.has_value()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::EIDAS,
                .message = "the eidas member is only for an eidas peer",
            };
        }
        if (destination_binding != Binding::REDIRECT) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorRule::SAML2INT_SDP_SP02,
                .message = "a saml2int AuthnRequest uses HTTP-Redirect",
                .rule = ErrorRule::SAML2INT_SDP_SP02,
            };
        }
        const AuthnRequestDetails &options = params.options;
        if (options.name_id_policy.has_value()) {
            const NameIdPolicy &policy = options.name_id_policy.value();
            if (policy.format.has_value() || policy.allow_create != std::optional<bool>(true)) {
                throw Refusal{
                    .reason = ErrorReason::INVALID_PARAMS,
                    .detail = ErrorRule::SAML2INT_SDP_SP04,
                    .message = "a saml2int NameIDPolicy has no Format and AllowCreate is true",
                    .rule = ErrorRule::SAML2INT_SDP_SP04,
                };
            }
        }
        if (options.requested_authn_context.has_value()) {
            const std::optional<Comparison> &comparison =
                options.requested_authn_context.value().comparison;
            if (comparison.has_value() && comparison.value() != Comparison::EXACT) {
                throw Refusal{
                    .reason = ErrorReason::INVALID_PARAMS,
                    .detail = ErrorRule::SAML2INT_SDP_SP07,
                    .message = "a saml2int RequestedAuthnContext uses Comparison exact",
                    .rule = ErrorRule::SAML2INT_SDP_SP07,
                };
            }
        }
        return;
    }
    case Profile::EIDAS:
        check_eidas_authn_request(params, local_entity);
        return;
    }
    throw Refusal{
        .reason = ErrorReason::INTERNAL_ERROR,
        .detail = ErrorDetail::PROFILE,
        .message = "the profile has no authn request create rule",
    };
}

// The text of an attribute value, for the length rule SDP-G02. Returns false for a value
// that has no text.
static const AttributeTyped *typed_attribute(const AttributeValue &value) {
    return std::get_if<AttributeTyped>(&value);
}

static bool attribute_value_text(const AttributeValue &value, std::string &text) {
    if (const AttributeText *item = std::get_if<AttributeText>(&value)) {
        text = item->text;
        return true;
    }
    if (const AttributeTyped *item = std::get_if<AttributeTyped>(&value)) {
        text = item->text;
        return true;
    }
    return false;
}

static const Attribute *find_eidas_attribute(const AssertionInput &assertion,
                                             std::string_view name) {
    for (const Attribute &attribute : assertion.attributes) {
        if (attribute.name == name) {
            return &attribute;
        }
    }
    return nullptr;
}

static void check_eidas_response_create(const ResponseCreateParams &params) {
    if (params.status.code != STATUS_SUCCESS) {
        return;
    }
    const AssertionInput &assertion = params.assertions[0];
    if (assertion.subject.name_id.value.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::NAME_ID,
            .message = "an eidas response has a NameID",
            .rule = ErrorRule::EIDAS_RESP_02,
        };
    }
    for (const AuthnStatementInput &statement : assertion.authn_statements) {
        if (!statement.context.class_ref.has_value() ||
            !loa_rank(statement.context.class_ref.value()).has_value()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::AUTHN_CONTEXT,
                .message = "an eidas AuthnContextClassRef is an eIDAS LoA URI",
                .rule = ErrorRule::EIDAS_RESP_03,
            };
        }
    }
    bool natural = false;
    for (const Attribute &attribute : assertion.attributes) {
        if (!attribute.name_format.has_value() || attribute.name_format.value() != ATTRNAME_URI) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::ATTRIBUTE,
                .message = "an eidas attribute has the NameFormat uri",
                .rule = ErrorRule::EIDAS_ATTR_02,
            };
        }
        if (attribute.values.empty()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::ATTRIBUTE,
                .message = "an eidas attribute has at least one value",
                .rule = ErrorRule::EIDAS_ATTR_02,
            };
        }
        for (const AttributeValue &value : attribute.values) {
            std::string text;
            if (!attribute_value_text(value, text) || text.empty()) {
                throw Refusal{
                    .reason = ErrorReason::INVALID_PARAMS,
                    .detail = ErrorDetail::ATTRIBUTE,
                    .message = "an eidas attribute value is not empty",
                    .rule = ErrorRule::EIDAS_ATTR_02,
                };
            }
        }
        if (is_eidas_natural_person(attribute.name)) {
            natural = true;
        } else if (!is_eidas_legal_person(attribute.name)) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::ATTRIBUTE,
                .message = "an eidas attribute is a natural or legal person attribute",
                .rule = ErrorRule::EIDAS_ATTR_02,
            };
        }
    }
    if (!natural) {
        return;
    }
    for (const char *name : {EIDAS_PERSON_IDENTIFIER, EIDAS_CURRENT_FAMILY_NAME,
                             EIDAS_CURRENT_GIVEN_NAME, EIDAS_DATE_OF_BIRTH}) {
        const Attribute *attribute = find_eidas_attribute(assertion, name);
        if (attribute == nullptr || attribute->values.empty()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::ATTRIBUTE,
                .message = "the mandatory natural person attributes are present",
                .rule = ErrorRule::EIDAS_ATTR_03,
            };
        }
    }
    const Attribute *birth = find_eidas_attribute(assertion, EIDAS_DATE_OF_BIRTH);
    if (birth == nullptr || birth->values.size() != 1) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::ATTRIBUTE,
            .message = "DateOfBirth has exactly one typed value",
            .rule = ErrorRule::EIDAS_ATTR_03,
        };
    }
    const AttributeTyped *typed = typed_attribute(birth->values[0]);
    if (typed == nullptr || typed->type.namespace_uri != XSD_NAMESPACE ||
        typed->type.name != "date") {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::ATTRIBUTE,
            .message = "DateOfBirth has the xsd:date type",
            .rule = ErrorRule::EIDAS_ATTR_03,
        };
    }
    const Attribute *identifier = find_eidas_attribute(assertion, EIDAS_PERSON_IDENTIFIER);
    if (identifier == nullptr || identifier->values.size() != 1) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::ATTRIBUTE,
            .message = "PersonIdentifier has exactly one value",
            .rule = ErrorRule::EIDAS_ATTR_03,
        };
    }
    std::string text;
    if (!attribute_value_text(identifier->values[0], text) || text.empty() ||
        text.size() > MAX_PROFILE_VALUE_BYTES ||
        text.find_first_of(" \t\r\n") != std::string::npos) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::ATTRIBUTE,
            .message = "PersonIdentifier has no white space and at most 256 bytes",
            .rule = ErrorRule::EIDAS_ATTR_03,
        };
    }
}

void check_response_create(const ResponseCreateParams &params, Profile profile,
                           const RoleDescriptor &local_entity) {
    if (profile == Profile::EIDAS) {
        check_eidas_response_create(params);
        return;
    }
    if (profile != Profile::SAML2INT) {
        return;
    }
    if (params.status.code != STATUS_SUCCESS) {
        return;
    }
    if (params.assertions.size() != 1) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorRule::SAML2INT_SDP_IDP10,
            .message = "a success response has exactly one assertion",
            .rule = ErrorRule::SAML2INT_SDP_IDP10,
        };
    }
    const AssertionInput &assertion = params.assertions[0];
    if (assertion.authn_statements.size() != 1) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorRule::SAML2INT_SDP_IDP10,
            .message = "an assertion has exactly one AuthnStatement",
            .rule = ErrorRule::SAML2INT_SDP_IDP10,
        };
    }
    // The builder writes one AttributeStatement for all attributes: the rule holds.
    if (!assertion.subject.name_id.format.has_value() ||
        assertion.subject.name_id.format.value() != NAMEID_TRANSIENT) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorRule::SAML2INT_SDP_IDP12,
            .message = "the NameID of a saml2int response is transient",
            .rule = ErrorRule::SAML2INT_SDP_IDP12,
        };
    }
    for (const Attribute &attribute : assertion.attributes) {
        if (!attribute.name_format.has_value() || attribute.name_format.value() != ATTRNAME_URI) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorRule::SAML2INT_SDP_IDP18,
                .message = "an attribute has the NameFormat uri",
                .rule = ErrorRule::SAML2INT_SDP_IDP18,
            };
        }
        for (const AttributeValue &value : attribute.values) {
            std::string text;
            if (attribute_value_text(value, text) && text.size() > MAX_PROFILE_VALUE_BYTES) {
                throw Refusal{
                    .reason = ErrorReason::INVALID_PARAMS,
                    .detail = ErrorRule::SAML2INT_SDP_G02,
                    .message = "an attribute value has more than 256 bytes",
                    .rule = ErrorRule::SAML2INT_SDP_G02,
                };
            }
        }
        if (attribute.name != SUBJECT_ID && attribute.name != PAIRWISE_ID) {
            continue;
        }
        if (attribute.values.size() != 1) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorRule::SAML2INT_SIA_3_3,
                .message = "subject-id and pairwise-id have exactly one value",
                .rule = ErrorRule::SAML2INT_SIA_3_3,
            };
        }
        std::string text;
        if (!sia_text(attribute.values[0], text)) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorRule::SAML2INT_SIA_3_3,
                .message = "subject-id and pairwise-id have a string value",
                .rule = ErrorRule::SAML2INT_SIA_3_3,
            };
        }
        if (!sia_value_is_valid(text)) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorRule::SAML2INT_SIA_3_3_1,
                .message = "the value of subject-id is uniqueID@scope",
                .rule = ErrorRule::SAML2INT_SIA_3_3_1,
            };
        }
        std::string_view scope(text);
        scope = scope.substr(scope.find('@') + 1);
        bool declared = false;
        for (const std::string &item : local_entity.scopes) {
            if (item == scope) {
                declared = true;
            }
        }
        if (!declared) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorRule::SAML2INT_SIA_3_5,
                .message = "the scope of subject-id is in the idp metadata",
                .rule = ErrorRule::SAML2INT_SIA_3_5,
            };
        }
    }
}

void check_logout_create(Profile profile, Binding binding, LogoutMessageKind kind) {
    if (profile != Profile::SAML2INT) {
        return;
    }
    if (binding != Binding::REDIRECT) {
        ErrorRule rule = ErrorRule::SAML2INT_SDP_IDP24;
        if (kind == LogoutMessageKind::REQUEST) {
            rule = ErrorRule::SAML2INT_SDP_SP25;
        }
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = rule,
            .message = "a saml2int logout message uses HTTP-Redirect",
            .rule = rule,
        };
    }
}

static const AuthnContextRequirement *authn_context_of(const Requirement &requirement) {
    const std::optional<AuthnContextRequirement> *value =
        std::visit([](const auto &form) { return &form.authn_context; }, requirement);
    if (!value->has_value()) {
        return nullptr;
    }
    return &value->value();
}

static Refusal authn_context_condition(const std::optional<ErrorRule> &rule,
                                       const std::string &message) {
    if (!rule.has_value()) {
        return Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::AUTHN_CONTEXT,
            .message = message,
            .data = ConditionErrorData{.check = ConditionCheck::AUTHN_CONTEXT},
        };
    }
    return Refusal{
        .reason = ErrorReason::CONDITION,
        .detail = ConditionCheck::AUTHN_CONTEXT,
        .message = message,
        .rule = rule,
        .data = ConditionErrorData{.check = ConditionCheck::AUTHN_CONTEXT},
    };
}

static Refusal authn_context_invalid(const std::optional<ErrorRule> &rule,
                                     const std::string &message) {
    if (!rule.has_value()) {
        return Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::AUTHN_CONTEXT,
            .message = message,
        };
    }
    return Refusal{
        .reason = ErrorReason::INVALID_PARAMS,
        .detail = ErrorDetail::AUTHN_CONTEXT,
        .message = message,
        .rule = rule,
    };
}

static void check_required_authn_context(const VerifiedMessage &message,
                                         const Requirement &requirement,
                                         const std::optional<ErrorRule> &rule) {
    const AuthnContextRequirement *required = authn_context_of(requirement);
    if (required == nullptr) {
        return;
    }
    xml::Node root = xml::root_of(message.document.get());
    if (status_code(root) != STATUS_SUCCESS) {
        return;
    }
    const bool minimum = required->comparison == Comparison::MINIMUM;
    std::optional<int64_t> wanted;
    if (minimum) {
        if (required->class_refs.size() != 1) {
            throw authn_context_invalid(rule, "a minimum requirement names exactly one class");
        }
        wanted = loa_rank(required->class_refs[0]);
        if (!wanted.has_value()) {
            throw authn_context_invalid(rule, "a minimum requirement uses an eIDAS LoA class");
        }
    }

    bool any_statement = false;
    for (xml::Node assertion : top_assertions(message)) {
        for (xml::Node statement : assertion.children(xml::SAML.AuthnStatement)) {
            any_statement = true;
            std::optional<xml::Node> context = statement.find_one_child(xml::SAML.AuthnContext);
            std::string class_ref;
            if (context.has_value()) {
                std::optional<xml::Node> class_node =
                    context.value().find_one_child(xml::SAML.AuthnContextClassRef);
                if (class_node.has_value()) {
                    class_ref = std::string(trim(class_node.value().expect_text()));
                }
            }
            bool satisfied = false;
            if (!class_ref.empty()) {
                if (minimum) {
                    std::optional<int64_t> rank = loa_rank(class_ref);
                    satisfied = rank.has_value() && rank.value() >= wanted.value();
                } else {
                    for (const std::string &item : required->class_refs) {
                        if (item == class_ref) {
                            satisfied = true;
                        }
                    }
                }
            }
            if (!satisfied) {
                throw authn_context_condition(
                    rule, "the response does not prove the required authentication context");
            }
        }
    }
    if (!any_statement) {
        throw authn_context_condition(rule, "the response has no authentication statement");
    }
}

void check_authn_context(Profile profile, const VerifiedMessage &message,
                         const Requirement &requirement) {
    // No default: a new Profile value must add a case here, and the warning stops the
    // build. The throw below is the fail-closed answer if a case is missing at run time.
    switch (profile) {
    case Profile::WEB_SSO:
        check_required_authn_context(message, requirement, std::nullopt);
        return;
    case Profile::SAML2INT: {
        const AuthnContextRequirement *required = authn_context_of(requirement);
        if (required == nullptr) {
            return;
        }
        if (required->comparison != Comparison::EXACT) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::AUTHN_CONTEXT,
                .message = "saml2int checks an exact authentication class only",
                .rule = ErrorRule::SAML2INT_REQ_AUTHN_CONTEXT,
            };
        }
        check_required_authn_context(message, requirement, ErrorRule::SAML2INT_REQ_AUTHN_CONTEXT);
        return;
    }
    case Profile::EIDAS: {
        xml::Node root = xml::root_of(message.document.get());
        if (status_code(root) != STATUS_SUCCESS) {
            return;
        }
        const AuthnContextRequirement *required = authn_context_of(requirement);
        if (required == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::AUTHN_CONTEXT,
                .message = "eidas needs require.authn_context",
                .rule = ErrorRule::EIDAS_LOA_03,
            };
        }
        for (xml::Node assertion : top_assertions(message)) {
            for (xml::Node statement : assertion.children(xml::SAML.AuthnStatement)) {
                std::optional<xml::Node> context = statement.find_one_child(xml::SAML.AuthnContext);
                std::optional<xml::Node> class_node;
                if (context.has_value()) {
                    class_node = context.value().find_one_child(xml::SAML.AuthnContextClassRef);
                }
                if (!class_node.has_value() ||
                    !loa_rank(trim(class_node.value().expect_text())).has_value()) {
                    throw Refusal{
                        .reason = ErrorReason::CONDITION,
                        .detail = ConditionCheck::AUTHN_CONTEXT,
                        .message = "the response class is not an eIDAS level-of-assurance URI",
                        .rule = ErrorRule::EIDAS_LOA_01,
                        .data = ConditionErrorData{.check = ConditionCheck::AUTHN_CONTEXT},
                    };
                }
            }
        }
        check_required_authn_context(message, requirement, ErrorRule::EIDAS_LOA_02);
        return;
    }
    }
    throw Refusal{
        .reason = ErrorReason::INTERNAL_ERROR,
        .detail = ErrorDetail::PROFILE,
        .message = "the profile has no authentication-context rule",
    };
}

static const std::optional<std::vector<std::string>> *
required_attributes_of(const Requirement &requirement) {
    return std::visit([](const auto &form) { return &form.required_attributes; }, requirement);
}

static std::optional<ErrorRule> required_attribute_rule(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
    case Profile::SAML2INT:
        return std::nullopt;
    case Profile::EIDAS:
        return ErrorRule::EIDAS_2_4_2_REQUIRED_ATTRIBUTE;
    }
    return std::nullopt;
}

void check_required_attributes(Profile profile, const VerifiedMessage &message,
                               const Requirement &requirement) {
    const std::optional<std::vector<std::string>> *required = required_attributes_of(requirement);
    if (required == nullptr || !required->has_value()) {
        return;
    }
    xml::Node root = xml::root_of(message.document.get());
    if (status_code(root) != STATUS_SUCCESS) {
        return;
    }
    const std::optional<ErrorRule> rule = required_attribute_rule(profile);
    for (const std::string &name : required->value()) {
        bool found = false;
        for (xml::Node assertion : top_assertions(message)) {
            for (xml::Node statement : assertion.children(xml::SAML.AttributeStatement)) {
                for (xml::Node attribute : statement.children(xml::SAML.Attribute)) {
                    std::string_view attribute_name =
                        attribute.attr("Name").transform(trim).value_or("");
                    if (attribute_name == std::string_view(name)) {
                        found = true;
                    }
                }
            }
        }
        if (!found) {
            const std::string text = "the response has no required attribute: " + name;
            if (!rule.has_value()) {
                throw Refusal{
                    .reason = ErrorReason::CONDITION,
                    .detail = ConditionCheck::REQUIRED_ATTRIBUTE,
                    .message = text,
                    .data = ConditionErrorData{.check = ConditionCheck::REQUIRED_ATTRIBUTE},
                };
            }
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::REQUIRED_ATTRIBUTE,
                .message = text,
                .rule = rule,
                .data = ConditionErrorData{.check = ConditionCheck::REQUIRED_ATTRIBUTE},
            };
        }
    }
}

} // namespace profiles
