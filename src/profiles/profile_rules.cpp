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
    std::string rsa_rule;
    std::string ec_rule;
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
    const std::string &failed_rule = type == EVP_PKEY_EC ? rule.ec_rule : rule.rsa_rule;
    const std::string message = "a certificate has a key that is too weak or of a wrong type";
    if (scope == CertificateRuleScope::START) {
        throw StartError{failed_rule + ": " + message};
    }
    throw metadata_error({
        .cause = "invalid",
        .rule = failed_rule,
        .message = message,
        .entity = "",
        .path = "",
    });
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
        .rsa_rule = "saml2int-SDP-MD06",
        .ec_rule = "saml2int-SDP-MD07",
    };
    if (profile == Profile::EIDAS) {
        rule.rsa_bits = MIN_EIDAS_RSA_BITS;
        rule.named_curve = true;
        rule.rsa_rule = "eidas-KEY-01";
        rule.ec_rule = "eidas-KEY-02";
    }
    for (const Certificate &certificate : role.certificates) {
        try {
            check_certificate_size(certificate, rule, CertificateRuleScope::PEER);
        } catch (const Refusal &refusal) {
            if (!refusal.rule.has_value()) {
                throw;
            }
            throw metadata_error({
                .cause = "invalid",
                .rule = refusal.rule,
                .message = refusal.message,
                .entity = entity,
                .path = path,
            });
        }
    }
    const std::string signing_rule =
        profile == Profile::EIDAS ? "eidas-KEY-01" : "saml2int-SDP-MD08";
    const std::string encryption_rule =
        profile == Profile::EIDAS ? "eidas-KEY-02" : "saml2int-SDP-MD08";
    if (role.role == Role::IDP && !has_peer_signing_certificate(role)) {
        throw metadata_error({
            .cause = "invalid",
            .rule = signing_rule,
            .message = "the idp metadata has no signing certificate",
            .entity = entity,
            .path = path,
        });
    }
    if (role.role == Role::SP && !has_peer_encryption_certificate(role)) {
        throw metadata_error({
            .cause = "invalid",
            .rule = encryption_rule,
            .message = "the sp metadata has no encryption certificate",
            .entity = entity,
            .path = path,
        });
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
                                     .rsa_rule = "saml2int-SDP-MD06",
                                     .ec_rule = "saml2int-SDP-MD07",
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
                                   .rsa_rule = "eidas-KEY-01",
                                   .ec_rule = "eidas-KEY-02",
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

std::vector<std::string> rule_ids(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
        return {};
    case Profile::SAML2INT:
        return {
            "saml2int-SDP-G01",   "saml2int-SDP-G02",   "saml2int-SDP-G03",
            "saml2int-SDP-G04",   "saml2int-SDP-MD02",  "saml2int-SDP-MD03",
            "saml2int-SDP-MD05",  "saml2int-SDP-MD06",  "saml2int-SDP-MD07",
            "saml2int-SDP-MD08",  "saml2int-SDP-IDP14", "saml2int-SDP-ALG01",
            "saml2int-SDP-SP02",  "saml2int-SDP-SP04",  "saml2int-SDP-SP05",
            "saml2int-SDP-SP06",  "saml2int-SDP-SP07",  "saml2int-SDP-IDP04",
            "saml2int-SDP-IDP05", "saml2int-SDP-IDP08", "saml2int-SDP-IDP09",
            "saml2int-SDP-IDP10", "saml2int-SDP-IDP11", "saml2int-SDP-IDP11b",
            "saml2int-SDP-IDP12", "saml2int-SDP-IDP18", "saml2int-SDP-IDP07",
            "saml2int-SDP-SP25",  "saml2int-SDP-IDP24", "saml2int-SIA-3.3",
            "saml2int-SIA-3.3.1", "saml2int-SIA-3.5",   "saml2int-REQ-AUTHN-CONTEXT",
        };
    case Profile::EIDAS:
        return {
            "eidas-SIG-01",  "eidas-SIG-02",
            "eidas-SIG-03",  "eidas-ENC-01",
            "eidas-ENC-02",  "eidas-KEY-01",
            "eidas-KEY-02",  "eidas-KEY-03",
            "eidas-ALG-01",  "eidas-LOA-01",
            "eidas-LOA-02",  "eidas-LOA-03",
            "eidas-REQ-01",  "eidas-REQ-02",
            "eidas-REQ-03",  "eidas-REQ-04",
            "eidas-REQ-05",  "eidas-REQ-06",
            "eidas-REQ-07",  "eidas-REQ-08",
            "eidas-REQ-09",  "eidas-ATTR-01",
            "eidas-RESP-02", "eidas-RESP-03",
            "eidas-ATTR-02", "eidas-ATTR-03",
            "eidas-MD-01",   "eidas-MD-02",
            "eidas-MD-03",   "eidas-MD-04",
            "eidas-MD-05",   "eidas-KEY-04",
            "eidas-IDP-07",  "eidas-2.4.2-required-attribute",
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

bool permits_signature_method(Profile profile, SignatureMethod method) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
        return method == SignatureMethod::RSA_SHA256 || method == SignatureMethod::ECDSA_SHA256;
    case Profile::EIDAS:
        switch (method) {
        case SignatureMethod::RSA_PSS_SHA256:
        case SignatureMethod::RSA_PSS_SHA384:
        case SignatureMethod::RSA_PSS_SHA512:
        case SignatureMethod::ECDSA_SHA256:
        case SignatureMethod::ECDSA_SHA384:
        case SignatureMethod::ECDSA_SHA512:
            return true;
        case SignatureMethod::RSA_SHA1:
        case SignatureMethod::RSA_SHA224:
        case SignatureMethod::RSA_SHA256:
        case SignatureMethod::RSA_SHA384:
        case SignatureMethod::RSA_SHA512:
        case SignatureMethod::ECDSA_SHA1:
        case SignatureMethod::ECDSA_SHA224:
            return false;
        }
        return false;
    }
    return false;
}

bool permits_digest(Profile profile, DigestMethod method) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
        return method == DigestMethod::SHA256;
    case Profile::EIDAS:
        switch (method) {
        case DigestMethod::SHA256:
        case DigestMethod::SHA384:
        case DigestMethod::SHA512:
            return true;
        case DigestMethod::SHA1:
        case DigestMethod::SHA224:
            return false;
        }
        return false;
    }
    return false;
}

bool permits_encryption_method(Profile profile, EncryptionMethod method) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
    case Profile::EIDAS:
        return method == EncryptionMethod::AES128_GCM || method == EncryptionMethod::AES256_GCM;
    }
    return false;
}

bool permits_key_transport(Profile profile, KeyTransportMethod method) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
        return method == KeyTransportMethod::RSA_OAEP_MGF1P ||
               method == KeyTransportMethod::RSA_OAEP;
    case Profile::EIDAS:
        return method == KeyTransportMethod::RSA_OAEP;
    }
    return false;
}

bool permits_key_agreement(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
        return false;
    case Profile::EIDAS:
        return true;
    }
    return false;
}

std::string algorithm_rule(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
        return "";
    case Profile::SAML2INT:
        return "saml2int-SDP-ALG01";
    case Profile::EIDAS:
        return "eidas-ALG-01";
    }
    return "";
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
            throw metadata_error({
                .cause = "invalid",
                .rule = "saml2int-SDP-MD03",
                .message = "the metadata file has no validUntil",
                .entity = entity,
                .path = path,
            });
        }
        if (role.key_descriptors_without_x509 != 0) {
            throw metadata_error({
                .cause = "invalid",
                .rule = "saml2int-SDP-MD05",
                .message = "a KeyDescriptor has no X509Certificate",
                .entity = entity,
                .path = path,
            });
        }
    }
    check_peer_keys(role, entity, path, profile);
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
        const std::string rule =
            profile == Profile::SAML2INT ? "saml2int-SDP-IDP09" : "eidas-SIG-01";
        throw signature_error("not_signed", rule,
                              "a success response needs a direct root signature");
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
            throw condition_error("profile", "saml2int-SDP-IDP10",
                                  "a success response needs exactly one assertion");
        }
    }
    for (xml::Node assertion : top_assertions(message)) {
        if (profile == Profile::SAML2INT) {
            if (assertion.count(xml::SAML.AuthnStatement) != 1 ||
                assertion.count(xml::SAML.AttributeStatement) > 1) {
                throw condition_error("profile", "saml2int-SDP-IDP10",
                                      "an assertion needs exactly one AuthnStatement and at "
                                      "most one AttributeStatement");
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
                throw condition_error("profile", "eidas-RESP-02",
                                      "an eIDAS assertion has no NameID");
            }
        }
        if (assertion.parent().name() != xml::SAML.EncryptedAssertion) {
            const std::string rule =
                profile == Profile::SAML2INT ? "saml2int-SDP-IDP11" : "eidas-ENC-01";
            throw condition_error("profile", rule,
                                  "the assertion of a success response must be encrypted");
        }
    }

    // saml2int SDP-IDP07: the caller can require a fresh authentication. The caller takes
    // the time from the `issue_instant` of the JSON result of its `authn_request.create`
    // call; it does not read the SAML XML. The process reads the AuthnInstant of the
    // response and compares it with that time.
    if (profile == Profile::SAML2INT || profile == Profile::EIDAS) {
        const std::string rule =
            profile == Profile::SAML2INT ? "saml2int-SDP-IDP07" : "eidas-IDP-07";
        const std::optional<std::string> *since = force_authn_since_of(requirement);
        if (since != nullptr && since->has_value()) {
            std::optional<int64_t> boundary = parse_utc_time(since->value());
            if (!boundary.has_value()) {
                throw invalid_params("force_authn_since", "force_authn_since is not a time in UTC");
            }
            for (xml::Node assertion : top_assertions(message)) {
                for (xml::Node statement : assertion.children(xml::SAML.AuthnStatement)) {
                    std::optional<int64_t> instant =
                        statement.attr("AuthnInstant").transform(trim).and_then(parse_utc_time);
                    if (!instant.has_value() || instant.value() < boundary.value()) {
                        throw condition_error(
                            "profile", rule,
                            "an AuthnInstant is before the time that the request requires");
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
        throw invalid_params("eidas", "eidas-REQ-07",
                             "an eidas AuthnRequest needs the eidas member");
    }
    const EidasRequest &request = options.eidas.value();
    if (options.force_authn.has_value() && !options.force_authn.value()) {
        throw invalid_params("force_authn", "eidas-REQ-02",
                             "an eidas AuthnRequest has ForceAuthn true");
    }
    if (options.is_passive.has_value() && options.is_passive.value()) {
        throw invalid_params("is_passive", "eidas-REQ-03",
                             "an eidas AuthnRequest has IsPassive false");
    }
    if (!options.requested_authn_context.has_value()) {
        throw invalid_params("requested_authn_context", "eidas-REQ-05",
                             "an eidas AuthnRequest needs RequestedAuthnContext");
    }
    const RequestedAuthnContext &context = options.requested_authn_context.value();
    if (!context.decl_refs.empty() || context.class_refs.empty()) {
        throw invalid_params("requested_authn_context", "eidas-REQ-05",
                             "the eidas RequestedAuthnContext has class references");
    }
    Comparison comparison = context.comparison.value_or(Comparison::EXACT);
    if (comparison == Comparison::MINIMUM) {
        if (context.class_refs.size() != 1 || !loa_rank(context.class_refs[0]).has_value()) {
            throw invalid_params("requested_authn_context", "eidas-REQ-05",
                                 "a minimum eidas RequestedAuthnContext has one eIDAS LoA class");
        }
    } else if (comparison == Comparison::EXACT) {
        for (const std::string &reference : context.class_refs) {
            if (!std::string_view(reference).starts_with(EIDAS_NOT_NOTIFIED_LOA_PREFIX)) {
                throw invalid_params(
                    "requested_authn_context", "eidas-REQ-05",
                    "an exact eidas RequestedAuthnContext uses NotNotified LoA classes");
            }
        }
    } else {
        throw invalid_params("requested_authn_context", "eidas-REQ-05",
                             "the eidas RequestedAuthnContext comparison is not known");
    }
    if (!options.name_id_policy.has_value()) {
        throw invalid_params("name_id_policy", "eidas-REQ-06",
                             "an eidas AuthnRequest needs NameIDPolicy");
    }
    for (const CallerElement &element : options.extensions) {
        if (element.namespace_uri == xml::NS_EIDAS) {
            throw invalid_params("extensions", "eidas-REQ-09",
                                 "the caller cannot give eIDAS extension elements");
        }
    }
    if (request.requested_attributes.empty()) {
        throw invalid_params("requested_attributes", "eidas-REQ-08",
                             "an eidas AuthnRequest requests at least one attribute");
    }
    bool natural = false;
    bool legal = false;
    for (const EidasRequestedAttribute &attribute : request.requested_attributes) {
        if (is_eidas_natural_person(attribute.name)) {
            natural = true;
        } else if (is_eidas_legal_person(attribute.name)) {
            legal = true;
        } else {
            throw invalid_params("requested_attributes", "eidas-REQ-08",
                                 "a requested attribute is not an eIDAS attribute");
        }
    }
    if (natural && legal) {
        throw invalid_params("requested_attributes", "eidas-ATTR-01",
                             "a request does not mix natural and legal person attributes");
    }
    if (natural) {
        for (const char *name : {EIDAS_PERSON_IDENTIFIER, EIDAS_CURRENT_FAMILY_NAME,
                                 EIDAS_CURRENT_GIVEN_NAME, EIDAS_DATE_OF_BIRTH}) {
            if (!has_required_eidas_attribute(request, name)) {
                throw invalid_params("requested_attributes", "eidas-REQ-08",
                                     "the mandatory natural person attributes are required");
            }
        }
    }
    const std::optional<SpType> &metadata_type = local_entity.sp_type;
    if (metadata_type.has_value() && request.sp_type.has_value()) {
        throw invalid_params("sp_type", "eidas-REQ-07",
                             "the metadata and the request must not both give SPType");
    }
    if (!metadata_type.has_value() && !request.sp_type.has_value()) {
        throw invalid_params("sp_type", "eidas-REQ-07",
                             "the metadata or the request must give SPType");
    }
}

void check_authn_request_create(const AuthnRequestCreateParams &params, Profile profile,
                                Binding destination_binding,
                                const RoleDescriptor &local_entity) {
    switch (profile) {
    case Profile::WEB_SSO:
        if (params.options.eidas.has_value()) {
            throw invalid_params("eidas", "the eidas member is only for an eidas peer");
        }
        return;
    case Profile::SAML2INT: {
        if (params.options.eidas.has_value()) {
            throw invalid_params("eidas", "the eidas member is only for an eidas peer");
        }
        if (destination_binding != Binding::REDIRECT) {
            throw invalid_params("saml2int-SDP-SP02", "saml2int-SDP-SP02",
                                 "a saml2int AuthnRequest uses HTTP-Redirect");
        }
        const AuthnRequestDetails &options = params.options;
        if (options.name_id_policy.has_value()) {
            const NameIdPolicy &policy = options.name_id_policy.value();
            if (policy.format.has_value() || policy.allow_create != std::optional<bool>(true)) {
                throw invalid_params(
                    "saml2int-SDP-SP04", "saml2int-SDP-SP04",
                    "a saml2int NameIDPolicy has no Format and AllowCreate is true");
            }
        }
        if (options.requested_authn_context.has_value()) {
            const std::optional<Comparison> &comparison =
                options.requested_authn_context.value().comparison;
            if (comparison.has_value() && comparison.value() != Comparison::EXACT) {
                throw invalid_params("saml2int-SDP-SP07", "saml2int-SDP-SP07",
                                     "a saml2int RequestedAuthnContext uses Comparison exact");
            }
        }
        return;
    }
    case Profile::EIDAS:
        check_eidas_authn_request(params, local_entity);
        return;
    }
    throw internal_error("profile", "the profile has no authn request create rule");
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
        throw invalid_params("name_id", "eidas-RESP-02", "an eidas response has a NameID");
    }
    for (const AuthnStatementInput &statement : assertion.authn_statements) {
        if (!statement.context.class_ref.has_value() ||
            !loa_rank(statement.context.class_ref.value()).has_value()) {
            throw invalid_params("authn_context", "eidas-RESP-03",
                                 "an eidas AuthnContextClassRef is an eIDAS LoA URI");
        }
    }
    bool natural = false;
    for (const Attribute &attribute : assertion.attributes) {
        if (!attribute.name_format.has_value() || attribute.name_format.value() != ATTRNAME_URI) {
            throw invalid_params("attribute", "eidas-ATTR-02",
                                 "an eidas attribute has the NameFormat uri");
        }
        if (attribute.values.empty()) {
            throw invalid_params("attribute", "eidas-ATTR-02",
                                 "an eidas attribute has at least one value");
        }
        for (const AttributeValue &value : attribute.values) {
            std::string text;
            if (!attribute_value_text(value, text) || text.empty()) {
                throw invalid_params("attribute", "eidas-ATTR-02",
                                     "an eidas attribute value is not empty");
            }
        }
        if (is_eidas_natural_person(attribute.name)) {
            natural = true;
        } else if (!is_eidas_legal_person(attribute.name)) {
            throw invalid_params("attribute", "eidas-ATTR-02",
                                 "an eidas attribute is a natural or legal person attribute");
        }
    }
    if (!natural) {
        return;
    }
    for (const char *name : {EIDAS_PERSON_IDENTIFIER, EIDAS_CURRENT_FAMILY_NAME,
                             EIDAS_CURRENT_GIVEN_NAME, EIDAS_DATE_OF_BIRTH}) {
        const Attribute *attribute = find_eidas_attribute(assertion, name);
        if (attribute == nullptr || attribute->values.empty()) {
            throw invalid_params("attribute", "eidas-ATTR-03",
                                 "the mandatory natural person attributes are present");
        }
    }
    const Attribute *birth = find_eidas_attribute(assertion, EIDAS_DATE_OF_BIRTH);
    if (birth == nullptr || birth->values.size() != 1) {
        throw invalid_params("attribute", "eidas-ATTR-03",
                             "DateOfBirth has exactly one typed value");
    }
    const AttributeTyped *typed = typed_attribute(birth->values[0]);
    if (typed == nullptr || typed->type.namespace_uri != XSD_NAMESPACE ||
        typed->type.name != "date") {
        throw invalid_params("attribute", "eidas-ATTR-03", "DateOfBirth has the xsd:date type");
    }
    const Attribute *identifier = find_eidas_attribute(assertion, EIDAS_PERSON_IDENTIFIER);
    if (identifier == nullptr || identifier->values.size() != 1) {
        throw invalid_params("attribute", "eidas-ATTR-03",
                             "PersonIdentifier has exactly one value");
    }
    std::string text;
    if (!attribute_value_text(identifier->values[0], text) || text.empty() ||
        text.size() > MAX_PROFILE_VALUE_BYTES ||
        text.find_first_of(" \t\r\n") != std::string::npos) {
        throw invalid_params("attribute", "eidas-ATTR-03",
                             "PersonIdentifier has no white space and at most 256 bytes");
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
        throw invalid_params("saml2int-SDP-IDP10", "saml2int-SDP-IDP10",
                             "a success response has exactly one assertion");
    }
    const AssertionInput &assertion = params.assertions[0];
    if (assertion.authn_statements.size() != 1) {
        throw invalid_params("saml2int-SDP-IDP10", "saml2int-SDP-IDP10",
                             "an assertion has exactly one AuthnStatement");
    }
    // The builder writes one AttributeStatement for all attributes: the rule holds.
    if (!assertion.subject.name_id.format.has_value() ||
        assertion.subject.name_id.format.value() != NAMEID_TRANSIENT) {
        throw invalid_params("saml2int-SDP-IDP12", "saml2int-SDP-IDP12",
                             "the NameID of a saml2int response is transient");
    }
    for (const Attribute &attribute : assertion.attributes) {
        if (!attribute.name_format.has_value() || attribute.name_format.value() != ATTRNAME_URI) {
            throw invalid_params("saml2int-SDP-IDP18", "saml2int-SDP-IDP18",
                                 "an attribute has the NameFormat uri");
        }
        for (const AttributeValue &value : attribute.values) {
            std::string text;
            if (attribute_value_text(value, text) && text.size() > MAX_PROFILE_VALUE_BYTES) {
                throw invalid_params("saml2int-SDP-G02", "saml2int-SDP-G02",
                                     "an attribute value has more than 256 bytes");
            }
        }
        if (attribute.name != SUBJECT_ID && attribute.name != PAIRWISE_ID) {
            continue;
        }
        if (attribute.values.size() != 1) {
            throw invalid_params("saml2int-SIA-3.3", "saml2int-SIA-3.3",
                                 "subject-id and pairwise-id have exactly one value");
        }
        std::string text;
        if (!sia_text(attribute.values[0], text)) {
            throw invalid_params("saml2int-SIA-3.3", "saml2int-SIA-3.3",
                                 "subject-id and pairwise-id have a string value");
        }
        if (!sia_value_is_valid(text)) {
            throw invalid_params("saml2int-SIA-3.3.1", "saml2int-SIA-3.3.1",
                                 "the value of subject-id is uniqueID@scope");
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
            throw invalid_params("saml2int-SIA-3.5", "saml2int-SIA-3.5",
                                 "the scope of subject-id is in the idp metadata");
        }
    }
}

void check_logout_create(Profile profile, Binding binding, LogoutMessageKind kind) {
    if (profile != Profile::SAML2INT) {
        return;
    }
    if (binding != Binding::REDIRECT) {
        const char *rule = "saml2int-SDP-IDP24";
        if (kind == LogoutMessageKind::REQUEST) {
            rule = "saml2int-SDP-SP25";
        }
        throw invalid_params(rule, rule, "a saml2int logout message uses HTTP-Redirect");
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

static Refusal authn_context_condition(const std::string &rule, const std::string &message) {
    if (rule.empty()) {
        return condition_error("authn_context", message);
    }
    return condition_error("authn_context", rule, message);
}

static Refusal authn_context_invalid(const std::string &rule, const std::string &message) {
    if (rule.empty()) {
        return invalid_params("authn_context", message);
    }
    return invalid_params("authn_context", rule, message);
}

static void check_required_authn_context(const VerifiedMessage &message,
                                         const Requirement &requirement, const std::string &rule) {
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
        check_required_authn_context(message, requirement, "");
        return;
    case Profile::SAML2INT: {
        const AuthnContextRequirement *required = authn_context_of(requirement);
        if (required == nullptr) {
            return;
        }
        if (required->comparison != Comparison::EXACT) {
            throw invalid_params("authn_context", "saml2int-REQ-AUTHN-CONTEXT",
                                 "saml2int checks an exact authentication class only");
        }
        check_required_authn_context(message, requirement, "saml2int-REQ-AUTHN-CONTEXT");
        return;
    }
    case Profile::EIDAS: {
        xml::Node root = xml::root_of(message.document.get());
        if (status_code(root) != STATUS_SUCCESS) {
            return;
        }
        const AuthnContextRequirement *required = authn_context_of(requirement);
        if (required == nullptr) {
            throw invalid_params("authn_context", "eidas-LOA-03",
                                 "eidas needs require.authn_context");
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
                    throw condition_error(
                        "authn_context", "eidas-LOA-01",
                        "the response class is not an eIDAS level-of-assurance URI");
                }
            }
        }
        check_required_authn_context(message, requirement, "eidas-LOA-02");
        return;
    }
    }
    throw internal_error("profile", "the profile has no authentication-context rule");
}

static const std::optional<std::vector<std::string>> *
required_attributes_of(const Requirement &requirement) {
    return std::visit([](const auto &form) { return &form.required_attributes; }, requirement);
}

static std::string required_attribute_rule(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
    case Profile::SAML2INT:
        return "";
    case Profile::EIDAS:
        return "eidas-2.4.2-required-attribute";
    }
    return "";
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
    const std::string rule = required_attribute_rule(profile);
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
            if (rule.empty()) {
                throw condition_error("required_attribute", text);
            }
            throw condition_error("required_attribute", rule, text);
        }
    }
}

} // namespace profiles
