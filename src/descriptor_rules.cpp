#include "descriptor_rules.hpp"

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <utility>

#include "base64.hpp"

// The name of the eIDAS entity attribute with the algorithms for the data that an identity
// provider accepts. eIDAS SAML Message Format 1.4.1, section 4.3.3.
static const char SUPPORTED_ENCRYPTION_ALGORITHMS[] =
    "http://eidas.europa.eu/entity-attributes/supported-encryption-algorithms";

// The entity ID of saml2int, in bytes. saml2int SDP-G04.
static const size_t MAX_SAML2INT_ENTITY_ID_BYTES = 256;

// The elements of one extensions list, in all its levels. descriptor-EXT-01.
static const size_t MAX_EXTENSION_ELEMENTS = 256;

static DescriptorProblem problem(const std::string &code, const std::string &pointer,
                                 const std::string &message) {
    return {.code = code, .pointer = pointer, .message = message};
}

// ---- The rules with a code ----

// descriptor-INDEX-01 and descriptor-INDEX-02 for one indexed list.
static void check_indexes(const std::vector<int64_t> &indexes, int64_t default_index,
                          const std::string &pointer, std::vector<DescriptorProblem> &found) {
    std::set<int64_t> seen(indexes.begin(), indexes.end());
    if (seen.size() != indexes.size()) {
        found.push_back(problem("descriptor-INDEX-01", pointer, "an index is there two times"));
    }
    if (!seen.contains(default_index)) {
        found.push_back(problem("descriptor-INDEX-02", pointer + "/default_index",
                                "default_index is not an index of the list"));
    }
}

// descriptor-ENDPOINT-01 for one list of endpoints: each pair of a binding and a location
// is there one time. A list with no binding gives "" for each binding.
static void check_endpoints(const std::vector<std::pair<std::string, std::string>> &places,
                            const std::string &pointer, std::vector<DescriptorProblem> &found) {
    std::set<std::pair<std::string, std::string>> seen(places.begin(), places.end());
    if (seen.size() != places.size()) {
        found.push_back(problem("descriptor-ENDPOINT-01", pointer,
                                "a binding with a location is there two times"));
    }
}

// descriptor-LANG-01 for one list of ui_info.
static void check_languages(const std::vector<std::string> &languages, const std::string &pointer,
                            std::vector<DescriptorProblem> &found) {
    std::set<std::string> seen(languages.begin(), languages.end());
    if (seen.size() != languages.size()) {
        found.push_back(problem("descriptor-LANG-01", pointer, "a language is there two times"));
    }
}

static std::vector<std::string> languages_of(const std::vector<LocalizedText> &texts) {
    std::vector<std::string> languages;
    for (const LocalizedText &text : texts) {
        languages.push_back(text.lang);
    }
    return languages;
}

static std::vector<std::string> languages_of(const std::vector<LocalizedUrl> &urls) {
    std::vector<std::string> languages;
    for (const LocalizedUrl &url : urls) {
        languages.push_back(url.lang);
    }
    return languages;
}

// The elements of an extensions list in all its levels. The function calls itself for
// each level: the decoder limits the levels to 4.
static size_t extension_count(const std::vector<ExtensionElement> &elements) {
    size_t count = 0;
    for (const ExtensionElement &element : elements) {
        count = count + 1;
        if (const ElementsContent *children = std::get_if<ElementsContent>(&element.content)) {
            count = count + extension_count(children->elements);
        }
    }
    return count;
}

// The JSON text of a certificate source, for a comparison of two sources.
static std::string source_text(const CertificateSource &source) {
    if (const CertificateFile *file = std::get_if<CertificateFile>(&source)) {
        return "file:" + file->path;
    }
    return "inline:" + std::get<CertificateInline>(source).der_base64;
}

std::vector<DescriptorProblem> descriptor_rule_problems(const SamlDescriptor &descriptor) {
    std::vector<DescriptorProblem> found;
    std::vector<std::pair<std::string, std::string>> logout;
    for (const SingleLogoutService &service : descriptor.single_logout_services) {
        logout.push_back({std::string(binding_text(service.binding)), service.location});
    }
    check_endpoints(logout, "/single_logout_services", found);

    if (const SpRole *sp = std::get_if<SpRole>(&descriptor.role)) {
        std::vector<int64_t> indexes;
        std::vector<std::pair<std::string, std::string>> places;
        for (const AssertionConsumerService &endpoint : sp->assertion_consumer_services.endpoints) {
            indexes.push_back(endpoint.index);
            places.push_back({"post", endpoint.location});
        }
        check_indexes(indexes, sp->assertion_consumer_services.default_index,
                      "/assertion_consumer_services", found);
        check_endpoints(places, "/assertion_consumer_services/endpoints", found);
        if (sp->attribute_consuming_services.has_value()) {
            std::vector<int64_t> service_indexes;
            for (const AttributeConsumingService &service :
                 sp->attribute_consuming_services.value().services) {
                service_indexes.push_back(service.index);
            }
            check_indexes(service_indexes, sp->attribute_consuming_services.value().default_index,
                          "/attribute_consuming_services", found);
        }
        if (sp->discovery_responses.has_value()) {
            std::vector<int64_t> response_indexes;
            std::vector<std::pair<std::string, std::string>> response_places;
            for (const DiscoveryResponse &endpoint : sp->discovery_responses.value().endpoints) {
                response_indexes.push_back(endpoint.index);
                response_places.push_back({"", endpoint.location});
            }
            check_indexes(response_indexes, sp->discovery_responses.value().default_index,
                          "/discovery_responses", found);
            check_endpoints(response_places, "/discovery_responses/endpoints", found);
        }
    }
    if (const IdpRole *idp = std::get_if<IdpRole>(&descriptor.role)) {
        std::vector<std::pair<std::string, std::string>> places;
        for (const SingleSignOnService &service : idp->single_sign_on_services) {
            places.push_back({std::string(binding_text(service.binding)), service.location});
        }
        check_endpoints(places, "/single_sign_on_services", found);
    }

    if (descriptor.ui_info.has_value()) {
        const UiInfo &info = descriptor.ui_info.value();
        check_languages(languages_of(info.display_names), "/ui_info/display_names", found);
        check_languages(languages_of(info.descriptions), "/ui_info/descriptions", found);
        std::vector<std::string> keyword_languages;
        for (const Keywords &keywords : info.keywords) {
            keyword_languages.push_back(keywords.lang);
        }
        check_languages(keyword_languages, "/ui_info/keywords", found);
        check_languages(languages_of(info.information_urls), "/ui_info/information_urls", found);
        check_languages(languages_of(info.privacy_statement_urls),
                        "/ui_info/privacy_statement_urls", found);
    }

    std::set<std::pair<std::string, std::string>> attribute_names;
    for (const DescriptorAttribute &attribute : descriptor.entity_attributes) {
        // An attribute with no name format and one with the format "" are different in the
        // reference; the format of the JSON is never "".
        std::pair<std::string, std::string> name = {attribute.name,
                                                    attribute.name_format.value_or("")};
        if (!attribute_names.insert(name).second) {
            found.push_back(problem("descriptor-ATTR-01", "/entity_attributes",
                                    "a name with its name format is there two times"));
        }
    }

    if (descriptor.algorithm_support.has_value()) {
        const std::vector<SigningMethodSupport> &methods =
            descriptor.algorithm_support.value().signing_methods;
        for (size_t i = 0; i < methods.size(); i++) {
            const std::optional<int64_t> &min_bits = methods[i].min_key_bits;
            const std::optional<int64_t> &max_bits = methods[i].max_key_bits;
            bool below =
                min_bits.has_value() && max_bits.has_value() && max_bits.value() < min_bits.value();
            if (below) {
                found.push_back(problem("descriptor-ALG-02",
                                        "/algorithm_support/signing_methods/" + std::to_string(i),
                                        "max_key_bits is less than min_key_bits"));
            }
        }
    }

    if (extension_count(descriptor.entity_extensions) > MAX_EXTENSION_ELEMENTS) {
        found.push_back(problem("descriptor-EXT-01", "/entity_extensions",
                                "the list has more than 256 elements in all its levels"));
    }
    if (extension_count(descriptor.role_extensions) > MAX_EXTENSION_ELEMENTS) {
        found.push_back(problem("descriptor-EXT-01", "/role_extensions",
                                "the list has more than 256 elements in all its levels"));
    }

    for (size_t i = 0; i < descriptor.keys.size(); i++) {
        for (size_t j = 0; j < i; j++) {
            const DescriptorKey &key = descriptor.keys[i];
            const DescriptorKey &other = descriptor.keys[j];
            bool common_use =
                (key_signs(key) && key_signs(other)) || (key_encrypts(key) && key_encrypts(other));
            if (common_use &&
                source_text(key_certificate(key)) == source_text(key_certificate(other))) {
                found.push_back(problem("descriptor-CERT-02", "/keys/" + std::to_string(i),
                                        "the certificate is in two keys with a use in common"));
            }
        }
    }
    return found;
}

// The DER bytes of a certificate source of a resolved descriptor. A source that is not
// base64 text gives its text: resolve_descriptor refuses such a source first.
static std::string source_der(const CertificateSource &source) {
    if (const CertificateInline *inline_source = std::get_if<CertificateInline>(&source)) {
        return decode_base64(inline_source->der_base64).value_or(inline_source->der_base64);
    }
    return "file:" + std::get<CertificateFile>(source).path;
}

std::vector<DescriptorProblem> descriptor_certificate_problems(const SamlDescriptor &resolved) {
    std::vector<DescriptorProblem> found;
    for (size_t i = 0; i < resolved.keys.size(); i++) {
        for (size_t j = 0; j < i; j++) {
            const DescriptorKey &key = resolved.keys[i];
            const DescriptorKey &other = resolved.keys[j];
            bool common_use =
                (key_signs(key) && key_signs(other)) || (key_encrypts(key) && key_encrypts(other));
            if (common_use &&
                source_der(key_certificate(key)) == source_der(key_certificate(other))) {
                found.push_back(problem("descriptor-CERT-02", "/keys/" + std::to_string(i),
                                        "the certificate is in two keys with a use in common"));
            }
        }
    }
    return found;
}

std::vector<DescriptorProblem> descriptor_signing_method_problems(const SamlDescriptor &descriptor,
                                                                  SignatureMethod method,
                                                                  int64_t key_bits) {
    if (!descriptor.algorithm_support.has_value() ||
        descriptor.algorithm_support.value().signing_methods.empty()) {
        return {};
    }
    for (const SigningMethodSupport &item : descriptor.algorithm_support.value().signing_methods) {
        bool above_minimum =
            !item.min_key_bits.has_value() || key_bits >= item.min_key_bits.value();
        bool below_maximum =
            !item.max_key_bits.has_value() || key_bits <= item.max_key_bits.value();
        if (item.method == method && above_minimum && below_maximum) {
            return {};
        }
    }
    return {problem("descriptor-ALG-01", "/algorithm_support/signing_methods",
                    "the signing methods do not have " +
                        std::string(signature_method_word(method)) + " for a key of " +
                        std::to_string(key_bits) +
                        " bits: the process signs the metadata with that method")};
}

// ---- The rules of the profiles ----

static bool names_profile(const SamlDescriptor &descriptor, profiles::Profile profile) {
    for (profiles::Profile named : descriptor.conforms_to) {
        if (named == profile) {
            return true;
        }
    }
    return false;
}

static bool has_key_that_encrypts(const SamlDescriptor &descriptor) {
    for (const DescriptorKey &key : descriptor.keys) {
        if (key_encrypts(key)) {
            return true;
        }
    }
    return false;
}

static bool is_gcm(EncryptionMethod method) {
    return method == EncryptionMethod::AES128_GCM || method == EncryptionMethod::AES256_GCM;
}

// The rules of saml2int_rules.
static void check_saml2int(const SamlDescriptor &descriptor,
                           std::vector<DescriptorProblem> &found) {
    if (descriptor.entity_id.size() > MAX_SAML2INT_ENTITY_ID_BYTES) {
        found.push_back(problem("saml2int-SDP-G04", "/entity_id",
                                "saml2int: the entity ID is more than 256 bytes"));
    }
    if (descriptor.algorithm_support.has_value()) {
        const AlgorithmSupport &support = descriptor.algorithm_support.value();
        for (DigestMethod method : support.digest_methods) {
            if (method != DigestMethod::SHA256) {
                found.push_back(problem("saml2int-SDP-ALG01", "/algorithm_support/digest_methods",
                                        "saml2int: the digest " +
                                            std::string(digest_method_word(method)) +
                                            " is not SHA-256"));
            }
        }
        for (const SigningMethodSupport &method : support.signing_methods) {
            if (method.method != SignatureMethod::RSA_SHA256 &&
                method.method != SignatureMethod::ECDSA_SHA256) {
                found.push_back(problem("saml2int-SDP-ALG01", "/algorithm_support/signing_methods",
                                        "saml2int: the signing method " +
                                            std::string(signature_method_word(method.method)) +
                                            " is not RSA-SHA256 or ECDSA-SHA256"));
            }
        }
    }
    for (size_t i = 0; i < descriptor.keys.size(); i++) {
        for (EncryptionMethod method : key_content_encryption_methods(descriptor.keys[i])) {
            if (!is_gcm(method)) {
                found.push_back(problem("saml2int-SDP-ALG01", "/keys/" + std::to_string(i),
                                        "saml2int: the algorithm for the data " +
                                            std::string(encryption_method_word(method)) +
                                            " is not AES-GCM"));
            }
        }
    }
    if (std::holds_alternative<SpRole>(descriptor.role)) {
        if (!has_key_that_encrypts(descriptor)) {
            found.push_back(problem("saml2int-SDP-MD08", "/keys",
                                    "saml2int: a service provider has an encryption key"));
        }
        return;
    }
    const IdpRole &idp = std::get<IdpRole>(descriptor.role);
    if (idp.scopes.empty()) {
        found.push_back(
            problem("saml2int-SDP-IDP14", "", "saml2int: an identity provider has a scope"));
    }
    for (const Scope &scope : idp.scopes) {
        if (std::holds_alternative<RegexpScope>(scope)) {
            found.push_back(problem("saml2int-SDP-IDP14", "/scopes",
                                    "saml2int: a scope is not a regular expression"));
        }
    }
}

static bool is_eidas_digest(DigestMethod method) {
    return method == DigestMethod::SHA256 || method == DigestMethod::SHA384 ||
           method == DigestMethod::SHA512;
}

static bool is_eidas_signing_method(SignatureMethod method) {
    return method == SignatureMethod::RSA_PSS_SHA256 || method == SignatureMethod::RSA_PSS_SHA384 ||
           method == SignatureMethod::RSA_PSS_SHA512 || method == SignatureMethod::ECDSA_SHA256 ||
           method == SignatureMethod::ECDSA_SHA384 || method == SignatureMethod::ECDSA_SHA512;
}

// eidas-ALG-01 for the algorithms of the keys.
static void check_eidas_keys(const SamlDescriptor &descriptor,
                             std::vector<DescriptorProblem> &found) {
    for (size_t i = 0; i < descriptor.keys.size(); i++) {
        std::string pointer = "/keys/" + std::to_string(i);
        const DescriptorKey &key = descriptor.keys[i];
        if (std::holds_alternative<SigningAndEncryptionKey>(key)) {
            found.push_back(problem("eidas-MD-02", pointer, "eIDAS: each key has one use"));
        }
        const EncryptionKey *encryption = std::get_if<EncryptionKey>(&key);
        if (encryption == nullptr) {
            continue;
        }
        if (encryption->content_encryption_methods.empty() ||
            encryption->key_transport_methods.empty()) {
            found.push_back(
                problem("eidas-ALG-01", pointer, "eIDAS: an encryption key names its algorithms"));
        }
        for (EncryptionMethod method : encryption->content_encryption_methods) {
            if (!is_gcm(method)) {
                found.push_back(problem("eidas-ALG-01", pointer,
                                        "eIDAS: the algorithm for the data " +
                                            std::string(encryption_method_word(method)) +
                                            " is not AES-GCM"));
            }
        }
        for (KeyTransportAlgorithm method : encryption->key_transport_methods) {
            if (method != KeyTransportAlgorithm::RSA_OAEP_SHA256) {
                found.push_back(problem("eidas-ALG-01", pointer,
                                        "eIDAS: the key transport " +
                                            std::string(key_transport_text(method)) +
                                            " is not rsa-oaep-sha256"));
            }
        }
    }
}

// eidas-ALG-01 for algorithm_support.
static void check_eidas_algorithm_support(const SamlDescriptor &descriptor,
                                          std::vector<DescriptorProblem> &found) {
    if (!descriptor.algorithm_support.has_value()) {
        found.push_back(problem("eidas-ALG-01", "", "eIDAS: the descriptor has algorithm_support"));
        return;
    }
    const AlgorithmSupport &support = descriptor.algorithm_support.value();
    if (support.digest_methods.empty() || support.signing_methods.empty()) {
        found.push_back(problem("eidas-ALG-01", "/algorithm_support",
                                "eIDAS: algorithm_support has digest_methods and signing_methods"));
    }
    for (DigestMethod method : support.digest_methods) {
        if (!is_eidas_digest(method)) {
            found.push_back(problem("eidas-ALG-01", "/algorithm_support/digest_methods",
                                    "eIDAS: the digest " + std::string(digest_method_word(method)) +
                                        " is not permitted"));
        }
    }
    for (const SigningMethodSupport &method : support.signing_methods) {
        if (!is_eidas_signing_method(method.method)) {
            found.push_back(problem("eidas-ALG-01", "/algorithm_support/signing_methods",
                                    "eIDAS: the signing method " +
                                        std::string(signature_method_word(method.method)) +
                                        " is not permitted"));
        }
    }
}

// descriptor-EIDAS-01: the entity attribute supported-encryption-algorithms.
static void check_eidas_entity_attributes(const SamlDescriptor &descriptor,
                                          std::vector<DescriptorProblem> &found) {
    bool sp = std::holds_alternative<SpRole>(descriptor.role);
    for (size_t i = 0; i < descriptor.entity_attributes.size(); i++) {
        const DescriptorAttribute &attribute = descriptor.entity_attributes[i];
        if (attribute.name != SUPPORTED_ENCRYPTION_ALGORITHMS) {
            continue;
        }
        std::string pointer = "/entity_attributes/" + std::to_string(i);
        if (sp) {
            found.push_back(problem("descriptor-EIDAS-01", pointer,
                                    "eIDAS: only an identity provider has the attribute "
                                    "supported-encryption-algorithms"));
        }
        for (const DescriptorAttributeValue &value : attribute.values) {
            std::string text;
            if (const TextValue *plain = std::get_if<TextValue>(&value)) {
                text = plain->text;
            } else {
                text = std::get<TypedTextValue>(value).text;
            }
            bool permitted = text == encryption_method_uri(EncryptionMethod::AES128_GCM) ||
                             text == encryption_method_uri(EncryptionMethod::AES256_GCM);
            if (!permitted) {
                found.push_back(problem("descriptor-EIDAS-01", pointer,
                                        "eIDAS: a value of supported-encryption-algorithms is "
                                        "not the URI of AES-GCM"));
            }
        }
    }
}

// The rules of eidas_rules.
static void check_eidas(const SamlDescriptor &descriptor, std::vector<DescriptorProblem> &found) {
    if (!descriptor.entity_id.starts_with("https://")) {
        found.push_back(
            problem("eidas-MD-04", "/entity_id", "eIDAS: the entity ID is an HTTPS URL"));
    }
    check_eidas_algorithm_support(descriptor, found);
    check_eidas_keys(descriptor, found);
    check_eidas_entity_attributes(descriptor, found);

    if (const SpRole *sp = std::get_if<SpRole>(&descriptor.role)) {
        if (!sp->eidas.has_value()) {
            found.push_back(
                problem("eidas-MD-05", "", "eIDAS: the descriptor has the eidas member"));
        } else {
            if (!sp->eidas.value().node_country.has_value()) {
                found.push_back(problem("eidas-MD-05", "/eidas",
                                        "eIDAS: the eidas member has "
                                        "node_country"));
            }
            if (!sp->eidas.value().sp_type.has_value()) {
                found.push_back(
                    problem("eidas-REQ-07", "/eidas", "eIDAS: a service provider has sp_type"));
            }
        }
        if (!sp->authn_requests_signed) {
            found.push_back(problem("eidas-REQ-01", "/authn_requests_signed",
                                    "eIDAS: a service provider signs its requests"));
        }
        if (!has_key_that_encrypts(descriptor)) {
            found.push_back(problem("eidas-KEY-02", "/keys",
                                    "eIDAS: a service provider has an encryption key"));
        }
        return;
    }
    const IdpRole &idp = std::get<IdpRole>(descriptor.role);
    if (!idp.eidas.has_value()) {
        found.push_back(problem("eidas-MD-05", "", "eIDAS: the descriptor has the eidas member"));
    }
    if (!idp.want_authn_requests_signed) {
        found.push_back(problem("eidas-REQ-01", "/want_authn_requests_signed",
                                "eIDAS: an identity provider wants signed requests"));
    }
}

std::vector<DescriptorProblem> descriptor_profile_problems(const SamlDescriptor &descriptor) {
    std::vector<DescriptorProblem> found;
    if (names_profile(descriptor, profiles::Profile::SAML2INT)) {
        check_saml2int(descriptor, found);
    }
    if (names_profile(descriptor, profiles::Profile::EIDAS)) {
        check_eidas(descriptor, found);
    }
    return found;
}
