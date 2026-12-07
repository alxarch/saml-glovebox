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

static std::vector<std::string> languages_of(const LocalizedTexts &texts) {
    std::vector<std::string> languages;
    for (const LocalizedText &text : texts.items) {
        languages.push_back(text.lang.text);
    }
    return languages;
}

static std::vector<std::string> languages_of(const LocalizedUrls &urls) {
    std::vector<std::string> languages;
    for (const LocalizedUrl &url : urls.items) {
        languages.push_back(url.lang.text);
    }
    return languages;
}

// The elements of an extensions list in all its levels: one function for each level of
// the model. The schema has four levels.
static size_t extension_count_4(const std::vector<ExtensionElement4> &elements) {
    return elements.size();
}

static size_t extension_count_3(const std::vector<ExtensionElement3> &elements) {
    size_t count = 0;
    for (const ExtensionElement3 &element : elements) {
        count = count + 1;
        switch (content_of_3(element)) {
        case ExtensionEmpty::content:
        case ExtensionText::content:
            break;
        case ExtensionElements3::content:
            count = count + extension_count_4(std::get<ExtensionElements3>(element).elements);
            break;
        }
    }
    return count;
}

static size_t extension_count_2(const std::vector<ExtensionElement2> &elements) {
    size_t count = 0;
    for (const ExtensionElement2 &element : elements) {
        count = count + 1;
        switch (content_of_2(element)) {
        case ExtensionEmpty::content:
        case ExtensionText::content:
            break;
        case ExtensionElements2::content:
            count = count + extension_count_3(std::get<ExtensionElements2>(element).elements);
            break;
        }
    }
    return count;
}

static size_t extension_count(const std::optional<std::vector<ExtensionElement1>> &elements) {
    size_t count = 0;
    for (const ExtensionElement1 &element : elements.value_or(std::vector<ExtensionElement1>{})) {
        count = count + 1;
        switch (content_of_1(element)) {
        case ExtensionEmpty::content:
        case ExtensionText::content:
            break;
        case ExtensionElements1::content:
            count = count + extension_count_2(std::get<ExtensionElements1>(element).elements);
            break;
        }
    }
    return count;
}

// The JSON text of a certificate source, for a comparison of two sources.
static std::string source_text(const DescriptorCertificate &certificate) {
    switch (source_of(certificate)) {
    case CertificateFile::source:
        return "file:" + std::get<CertificateFile>(certificate).path.text;
    case CertificateInline::source:
        return "inline:" + std::get<CertificateInline>(certificate).der_base64.text;
    }
}

// The rules of the members of a service provider.
static void check_sp(const SpDescriptor &sp, std::vector<DescriptorProblem> &found) {
    std::vector<int64_t> indexes;
    std::vector<std::pair<std::string, std::string>> places;
    for (const AssertionConsumerService &endpoint :
         sp.assertion_consumer_services.endpoints.items) {
        indexes.push_back(endpoint.index.number);
        places.push_back({"post", endpoint.location.text});
    }
    check_indexes(indexes, sp.assertion_consumer_services.default_index.number,
                  "/assertion_consumer_services", found);
    check_endpoints(places, "/assertion_consumer_services/endpoints", found);
    if (sp.attribute_consuming_services.has_value()) {
        std::vector<int64_t> service_indexes;
        for (const AttributeConsumingService &service :
             sp.attribute_consuming_services.value().services.items) {
            service_indexes.push_back(service.index.number);
        }
        check_indexes(service_indexes, sp.attribute_consuming_services.value().default_index.number,
                      "/attribute_consuming_services", found);
    }
    if (sp.discovery_responses.has_value()) {
        std::vector<int64_t> response_indexes;
        std::vector<std::pair<std::string, std::string>> response_places;
        for (const DiscoveryResponse &endpoint : sp.discovery_responses.value().endpoints.items) {
            response_indexes.push_back(endpoint.index.number);
            response_places.push_back({"", endpoint.location.text});
        }
        check_indexes(response_indexes, sp.discovery_responses.value().default_index.number,
                      "/discovery_responses", found);
        check_endpoints(response_places, "/discovery_responses/endpoints", found);
    }
}

// The rules of the members of an identity provider.
static void check_idp(const IdpDescriptor &idp, std::vector<DescriptorProblem> &found) {
    std::vector<std::pair<std::string, std::string>> places;
    for (const SingleSignOnService &service : idp.single_sign_on_services.items) {
        places.push_back({std::string(binding_text(service.binding)), service.location.text});
    }
    check_endpoints(places, "/single_sign_on_services", found);
}

std::vector<DescriptorProblem> descriptor_rule_problems(const SamlDescriptor &descriptor) {
    const SamlForm &form = descriptor.form;
    std::vector<DescriptorProblem> found;
    std::vector<std::pair<std::string, std::string>> logout;
    for (const SingleLogoutService &service :
         single_logout_services_of(form).value_or(SingleLogoutServices{}).items) {
        logout.push_back({std::string(binding_text(service.binding)), service.location.text});
    }
    check_endpoints(logout, "/single_logout_services", found);

    switch (role_of(form)) {
    case SpDescriptor::role:
        check_sp(std::get<SpDescriptor>(form), found);
        break;
    case IdpDescriptor::role:
        check_idp(std::get<IdpDescriptor>(form), found);
        break;
    }

    const std::optional<UiInfo> &ui_info = ui_info_of(form);
    if (ui_info.has_value()) {
        const UiInfo &info = ui_info.value();
        check_languages(languages_of(info.display_names.value_or(LocalizedTexts{})),
                        "/ui_info/display_names", found);
        check_languages(languages_of(info.descriptions.value_or(LocalizedTexts{})),
                        "/ui_info/descriptions", found);
        std::vector<std::string> keyword_languages;
        for (const Keywords &keywords : info.keywords.value_or(KeywordLists{}).items) {
            keyword_languages.push_back(keywords.lang.text);
        }
        check_languages(keyword_languages, "/ui_info/keywords", found);
        check_languages(languages_of(info.information_urls.value_or(LocalizedUrls{})),
                        "/ui_info/information_urls", found);
        check_languages(languages_of(info.privacy_statement_urls.value_or(LocalizedUrls{})),
                        "/ui_info/privacy_statement_urls", found);
    }

    std::set<std::pair<std::string, std::string>> attribute_names;
    for (const DescriptorAttribute &attribute :
         entity_attributes_of(form).value_or(std::vector<DescriptorAttribute>{})) {
        // An attribute with no name format and one with the format "" are different in the
        // reference; the format of the JSON is never "".
        std::pair<std::string, std::string> name = {attribute.name.text,
                                                    attribute.name_format.value_or(Uri{}).text};
        if (!attribute_names.insert(name).second) {
            found.push_back(problem("descriptor-ATTR-01", "/entity_attributes",
                                    "a name with its name format is there two times"));
        }
    }

    const std::optional<AlgorithmSupport> &algorithm_support = algorithm_support_of(form);
    if (algorithm_support.has_value()) {
        std::vector<SigningMethodSupport> methods =
            algorithm_support.value().signing_methods.value_or(SigningMethods{}).items;
        for (size_t i = 0; i < methods.size(); i++) {
            const std::optional<KeyBits> &min_bits = methods[i].min_key_bits;
            const std::optional<KeyBits> &max_bits = methods[i].max_key_bits;
            bool below = min_bits.has_value() && max_bits.has_value() &&
                         max_bits.value().number < min_bits.value().number;
            if (below) {
                found.push_back(problem("descriptor-ALG-02",
                                        "/algorithm_support/signing_methods/" + std::to_string(i),
                                        "max_key_bits is less than min_key_bits"));
            }
        }
    }

    if (extension_count(entity_extensions_of(form)) > MAX_EXTENSION_ELEMENTS) {
        found.push_back(problem("descriptor-EXT-01", "/entity_extensions",
                                "the list has more than 256 elements in all its levels"));
    }
    if (extension_count(role_extensions_of(form)) > MAX_EXTENSION_ELEMENTS) {
        found.push_back(problem("descriptor-EXT-01", "/role_extensions",
                                "the list has more than 256 elements in all its levels"));
    }

    const std::vector<DescriptorKey> &keys = keys_of(form);
    for (size_t i = 0; i < keys.size(); i++) {
        for (size_t j = 0; j < i; j++) {
            const DescriptorKey &key = keys[i];
            const DescriptorKey &other = keys[j];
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
static std::string source_der(const DescriptorCertificate &certificate) {
    switch (source_of(certificate)) {
    case CertificateFile::source:
        return "file:" + std::get<CertificateFile>(certificate).path.text;
    case CertificateInline::source: {
        const std::string &text = std::get<CertificateInline>(certificate).der_base64.text;
        return decode_base64(text).value_or(text);
    }
    }
}

std::vector<DescriptorProblem> descriptor_certificate_problems(const SamlDescriptor &resolved) {
    std::vector<DescriptorProblem> found;
    const std::vector<DescriptorKey> &keys = keys_of(resolved.form);
    for (size_t i = 0; i < keys.size(); i++) {
        for (size_t j = 0; j < i; j++) {
            const DescriptorKey &key = keys[i];
            const DescriptorKey &other = keys[j];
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
    const std::optional<AlgorithmSupport> &support = algorithm_support_of(descriptor.form);
    if (!support.has_value() || !support.value().signing_methods.has_value()) {
        return {};
    }
    for (const SigningMethodSupport &item : support.value().signing_methods.value().items) {
        bool above_minimum =
            !item.min_key_bits.has_value() || key_bits >= item.min_key_bits.value().number;
        bool below_maximum =
            !item.max_key_bits.has_value() || key_bits <= item.max_key_bits.value().number;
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
    for (profiles::Profile named : conforms_to_of(descriptor.form)) {
        if (named == profile) {
            return true;
        }
    }
    return false;
}

static bool has_key_that_encrypts(const SamlDescriptor &descriptor) {
    for (const DescriptorKey &key : keys_of(descriptor.form)) {
        if (key_encrypts(key)) {
            return true;
        }
    }
    return false;
}

static bool is_gcm(EncryptionMethod method) {
    return method == EncryptionMethod::AES128_GCM || method == EncryptionMethod::AES256_GCM;
}

// saml2int-SDP-MD08 and saml2int-SDP-IDP14: the rules of saml2int for one role.
static void check_saml2int_sp(const SamlDescriptor &descriptor,
                              std::vector<DescriptorProblem> &found) {
    if (!has_key_that_encrypts(descriptor)) {
        found.push_back(problem("saml2int-SDP-MD08", "/keys",
                                "saml2int: a service provider has an encryption key"));
    }
}

static void check_saml2int_idp(const IdpDescriptor &idp, std::vector<DescriptorProblem> &found) {
    if (!idp.scopes.has_value()) {
        found.push_back(
            problem("saml2int-SDP-IDP14", "", "saml2int: an identity provider has a scope"));
        return;
    }
    for (const Scope &scope : idp.scopes.value().items) {
        switch (match_of(scope)) {
        case LiteralScope::match:
            break;
        case RegexpScope::match:
            found.push_back(problem("saml2int-SDP-IDP14", "/scopes",
                                    "saml2int: a scope is not a regular expression"));
            break;
        }
    }
}

// The rules of saml2int_rules.
static void check_saml2int(const SamlDescriptor &descriptor,
                           std::vector<DescriptorProblem> &found) {
    const SamlForm &form = descriptor.form;
    if (entity_id_of(form).size() > MAX_SAML2INT_ENTITY_ID_BYTES) {
        found.push_back(problem("saml2int-SDP-G04", "/entity_id",
                                "saml2int: the entity ID is more than 256 bytes"));
    }
    const std::optional<AlgorithmSupport> &algorithm_support = algorithm_support_of(form);
    if (algorithm_support.has_value()) {
        const AlgorithmSupport &support = algorithm_support.value();
        for (DigestMethod method : support.digest_methods.value_or(DigestMethods{}).items) {
            if (method != DigestMethod::SHA256) {
                found.push_back(problem("saml2int-SDP-ALG01", "/algorithm_support/digest_methods",
                                        "saml2int: the digest " +
                                            std::string(digest_method_word(method)) +
                                            " is not SHA-256"));
            }
        }
        for (const SigningMethodSupport &method :
             support.signing_methods.value_or(SigningMethods{}).items) {
            if (method.method != SignatureMethod::RSA_SHA256 &&
                method.method != SignatureMethod::ECDSA_SHA256) {
                found.push_back(problem("saml2int-SDP-ALG01", "/algorithm_support/signing_methods",
                                        "saml2int: the signing method " +
                                            std::string(signature_method_word(method.method)) +
                                            " is not RSA-SHA256 or ECDSA-SHA256"));
            }
        }
    }
    const std::vector<DescriptorKey> &keys = keys_of(form);
    for (size_t i = 0; i < keys.size(); i++) {
        for (EncryptionMethod method : key_content_encryption_methods(keys[i])) {
            if (!is_gcm(method)) {
                found.push_back(problem("saml2int-SDP-ALG01", "/keys/" + std::to_string(i),
                                        "saml2int: the algorithm for the data " +
                                            std::string(encryption_method_word(method)) +
                                            " is not AES-GCM"));
            }
        }
    }
    switch (role_of(form)) {
    case SpDescriptor::role:
        check_saml2int_sp(descriptor, found);
        return;
    case IdpDescriptor::role:
        check_saml2int_idp(std::get<IdpDescriptor>(form), found);
        return;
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

// eidas-ALG-01 for the algorithms of one encryption key.
static void check_eidas_encryption_key(const EncryptionKey &key, const std::string &pointer,
                                       std::vector<DescriptorProblem> &found) {
    if (!key.content_encryption_methods.has_value() || !key.key_transport_methods.has_value()) {
        found.push_back(
            problem("eidas-ALG-01", pointer, "eIDAS: an encryption key names its algorithms"));
    }
    for (EncryptionMethod method :
         key.content_encryption_methods.value_or(ContentEncryptionMethods{}).items) {
        if (!is_gcm(method)) {
            found.push_back(problem("eidas-ALG-01", pointer,
                                    "eIDAS: the algorithm for the data " +
                                        std::string(encryption_method_word(method)) +
                                        " is not AES-GCM"));
        }
    }
    for (KeyTransportAlgorithm method :
         key.key_transport_methods.value_or(KeyTransportMethods{}).items) {
        if (method != KeyTransportAlgorithm::RSA_OAEP_SHA256) {
            found.push_back(problem("eidas-ALG-01", pointer,
                                    "eIDAS: the key transport " +
                                        std::string(key_transport_text(method)) +
                                        " is not rsa-oaep-sha256"));
        }
    }
}

// eidas-MD-02 and eidas-ALG-01 for the keys.
static void check_eidas_keys(const SamlDescriptor &descriptor,
                             std::vector<DescriptorProblem> &found) {
    const std::vector<DescriptorKey> &keys = keys_of(descriptor.form);
    for (size_t i = 0; i < keys.size(); i++) {
        std::string pointer = "/keys/" + std::to_string(i);
        const DescriptorKey &key = keys[i];
        switch (use_of(key)) {
        case SigningKey::use:
            break;
        case EncryptionKey::use:
            check_eidas_encryption_key(std::get<EncryptionKey>(key), pointer, found);
            break;
        case SigningAndEncryptionKey::use:
            found.push_back(problem("eidas-MD-02", pointer, "eIDAS: each key has one use"));
            break;
        }
    }
}

// eidas-ALG-01 for algorithm_support.
static void check_eidas_algorithm_support(const SamlDescriptor &descriptor,
                                          std::vector<DescriptorProblem> &found) {
    const std::optional<AlgorithmSupport> &algorithm_support =
        algorithm_support_of(descriptor.form);
    if (!algorithm_support.has_value()) {
        found.push_back(problem("eidas-ALG-01", "", "eIDAS: the descriptor has algorithm_support"));
        return;
    }
    const AlgorithmSupport &support = algorithm_support.value();
    if (!support.digest_methods.has_value() || !support.signing_methods.has_value()) {
        found.push_back(problem("eidas-ALG-01", "/algorithm_support",
                                "eIDAS: algorithm_support has digest_methods and signing_methods"));
    }
    for (DigestMethod method : support.digest_methods.value_or(DigestMethods{}).items) {
        if (!is_eidas_digest(method)) {
            found.push_back(problem("eidas-ALG-01", "/algorithm_support/digest_methods",
                                    "eIDAS: the digest " + std::string(digest_method_word(method)) +
                                        " is not permitted"));
        }
    }
    for (const SigningMethodSupport &method :
         support.signing_methods.value_or(SigningMethods{}).items) {
        if (!is_eidas_signing_method(method.method)) {
            found.push_back(problem("eidas-ALG-01", "/algorithm_support/signing_methods",
                                    "eIDAS: the signing method " +
                                        std::string(signature_method_word(method.method)) +
                                        " is not permitted"));
        }
    }
}

// The text of an attribute value of each form.
static const std::string &value_text(const DescriptorAttributeValue &value) {
    switch (type_of(value)) {
    case TextValue::type:
        return std::get<TextValue>(value).text;
    case TypedTextValue::type:
        return std::get<TypedTextValue>(value).text;
    }
}

// descriptor-EIDAS-01: each value of the entity attribute supported-encryption-algorithms
// is the URI of AES-GCM.
static void check_eidas_entity_attributes(const SamlDescriptor &descriptor,
                                          std::vector<DescriptorProblem> &found) {
    std::vector<DescriptorAttribute> attributes =
        entity_attributes_of(descriptor.form).value_or(std::vector<DescriptorAttribute>{});
    for (size_t i = 0; i < attributes.size(); i++) {
        if (attributes[i].name.text != SUPPORTED_ENCRYPTION_ALGORITHMS) {
            continue;
        }
        for (const DescriptorAttributeValue &value : attributes[i].values) {
            const std::string &text = value_text(value);
            bool permitted = text == encryption_method_uri(EncryptionMethod::AES128_GCM) ||
                             text == encryption_method_uri(EncryptionMethod::AES256_GCM);
            if (!permitted) {
                found.push_back(problem("descriptor-EIDAS-01",
                                        "/entity_attributes/" + std::to_string(i),
                                        "eIDAS: a value of supported-encryption-algorithms is "
                                        "not the URI of AES-GCM"));
            }
        }
    }
}

// descriptor-EIDAS-01: only an identity provider has the entity attribute
// supported-encryption-algorithms.
static void check_eidas_sp_entity_attributes(const SpDescriptor &sp,
                                             std::vector<DescriptorProblem> &found) {
    std::vector<DescriptorAttribute> attributes =
        sp.entity_attributes.value_or(std::vector<DescriptorAttribute>{});
    for (size_t i = 0; i < attributes.size(); i++) {
        if (attributes[i].name.text == SUPPORTED_ENCRYPTION_ALGORITHMS) {
            found.push_back(problem("descriptor-EIDAS-01",
                                    "/entity_attributes/" + std::to_string(i),
                                    "eIDAS: only an identity provider has the attribute "
                                    "supported-encryption-algorithms"));
        }
    }
}

// The rules of eidas_rules for a service provider.
static void check_eidas_sp(const SamlDescriptor &descriptor, const SpDescriptor &sp,
                           std::vector<DescriptorProblem> &found) {
    check_eidas_sp_entity_attributes(sp, found);
    if (!sp.eidas.has_value()) {
        found.push_back(problem("eidas-MD-05", "", "eIDAS: the descriptor has the eidas member"));
    } else {
        if (!sp.eidas.value().node_country.has_value()) {
            found.push_back(
                problem("eidas-MD-05", "/eidas", "eIDAS: the eidas member has node_country"));
        }
        if (!sp.eidas.value().sp_type.has_value()) {
            found.push_back(
                problem("eidas-REQ-07", "/eidas", "eIDAS: a service provider has sp_type"));
        }
    }
    if (!sp.authn_requests_signed) {
        found.push_back(problem("eidas-REQ-01", "/authn_requests_signed",
                                "eIDAS: a service provider signs its requests"));
    }
    if (!has_key_that_encrypts(descriptor)) {
        found.push_back(
            problem("eidas-KEY-02", "/keys", "eIDAS: a service provider has an encryption key"));
    }
}

// The rules of eidas_rules for an identity provider.
static void check_eidas_idp(const IdpDescriptor &idp, std::vector<DescriptorProblem> &found) {
    if (!idp.eidas.has_value()) {
        found.push_back(problem("eidas-MD-05", "", "eIDAS: the descriptor has the eidas member"));
    }
    if (!idp.want_authn_requests_signed) {
        found.push_back(problem("eidas-REQ-01", "/want_authn_requests_signed",
                                "eIDAS: an identity provider wants signed requests"));
    }
}

// The rules of eidas_rules.
static void check_eidas(const SamlDescriptor &descriptor, std::vector<DescriptorProblem> &found) {
    if (!entity_id_of(descriptor.form).starts_with("https://")) {
        found.push_back(
            problem("eidas-MD-04", "/entity_id", "eIDAS: the entity ID is an HTTPS URL"));
    }
    check_eidas_algorithm_support(descriptor, found);
    check_eidas_keys(descriptor, found);
    check_eidas_entity_attributes(descriptor, found);
    switch (role_of(descriptor.form)) {
    case SpDescriptor::role:
        check_eidas_sp(descriptor, std::get<SpDescriptor>(descriptor.form), found);
        return;
    case IdpDescriptor::role:
        check_eidas_idp(std::get<IdpDescriptor>(descriptor.form), found);
        return;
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
