#include "descriptor.hpp"

#include <array>
#include <cstdint>
#include <ctime>

#include <openssl/x509.h>

#include "algorithms.hpp"
#include "base64.hpp"
#include "descriptor_forms.hpp"
#include "files.hpp"
#include "handles.hpp"
#include "limits.hpp"
#include "refusal.hpp"
#include "xml/xml.hpp"

static const char SAML_PROTOCOL[] = "urn:oasis:names:tc:SAML:2.0:protocol";

// The value of an xs:boolean attribute: "true", "false", "1" or "0", with or without white
// space at the ends. Nothing if the element does not have the attribute. Throws a Refusal
// ("malformed", detail "boolean") for other text (SPECIFICATION.md, section 6.3.1): such a
// value is not silently false.
static std::optional<bool> optional_flag(xml::Node element, const char *name) {
    std::optional<std::string_view> text = element.attr(name).transform(trim);
    if (!text.has_value()) {
        return std::nullopt;
    }
    if (text.value() == "true" || text.value() == "1") {
        return true;
    }
    if (text.value() == "false" || text.value() == "0") {
        return false;
    }
    throw malformed_error(ErrorDetail::BOOLEAN, std::string("the attribute ") + name +
                                                    " of the metadata is not true, false, 1 or 0");
}

// The value of an xs:boolean attribute whose absence means false.
static bool flag(xml::Node element, const char *name) {
    return optional_flag(element, name).value_or(false);
}

// A time of a certificate as text in UTC. `what` names the time in a refusal.
static std::string certificate_time_text(const ASN1_TIME *time, const std::string &what) {
    std::tm parts = {};
    if (ASN1_TIME_to_tm(time, &parts) != 1) {
        throw malformed_error(ErrorDetail::CERTIFICATE,
                              "a certificate of the metadata has no correct " + what);
    }
    std::array<char, 32> text = {};
    std::strftime(text.data(), text.size(), "%Y-%m-%dT%H:%M:%SZ", &parts);
    return std::string(text.data());
}

// Makes a Certificate from the text of one ds:X509Certificate element.
static Certificate read_certificate(const std::string &element_content) {
    Certificate certificate;
    for (char character : element_content) {
        if (character != ' ' && character != '\t' && character != '\r' && character != '\n') {
            certificate.base64 += character;
        }
    }
    std::optional<std::string> der = decode_base64(certificate.base64);
    if (!der.has_value()) {
        throw malformed_error(ErrorDetail::CERTIFICATE,
                              "a certificate of the metadata is not base64 text");
    }
    certificate.der = der.value();

    std::string base64 = certificate.base64;
    certificate = certificate_from_der(certificate.der);
    certificate.base64 = base64;
    return certificate;
}

Certificate certificate_from_der(const std::string &der) {
    Certificate certificate;
    certificate.der = der;
    // OpenSSL must be able to read the certificate, and all the bytes must be the
    // certificate.
    const uint8_t *position = reinterpret_cast<const uint8_t *>(der.data());
    const uint8_t *end = position + der.size();
    X509Certificate parsed(d2i_X509(nullptr, &position, static_cast<int64_t>(der.size())));
    if (parsed == nullptr || position != end) {
        throw malformed_error(ErrorDetail::CERTIFICATE, "a certificate cannot be read");
    }
    certificate.sha256 = sha256_hex(der);
    certificate.not_before = certificate_time_text(X509_get0_notBefore(parsed.get()), "start time");
    certificate.not_after = certificate_time_text(X509_get0_notAfter(parsed.get()), "end time");
    return certificate;
}

// Adds the certificates of the md:KeyDescriptor elements of a role to `role`.
static void read_certificates(xml::Node role_element, RoleDescriptor &role) {
    for (xml::Node key_descriptor : role_element.children(xml::MD.KeyDescriptor)) {
        // A key with no `use` is for signatures and for encryption.
        std::string_view use = key_descriptor.attr("use").transform(trim).value_or("");
        if (use != "" && use != "signing" && use != "encryption") {
            throw malformed_error(ErrorDetail::KEY_USE,
                                  "a KeyDescriptor has a use that is not signing or encryption");
        }
        bool for_signing = use == "" || use == "signing";
        bool for_encryption = use == "" || use == "encryption";
        bool has_x509 = false;
        if (use.empty()) {
            role.key_descriptors_without_use++;
        }

        // Only ds:KeyInfo/ds:X509Data/ds:X509Certificate is read.
        for (xml::Node key_info : key_descriptor.children(xml::DSIG.KeyInfo)) {
            for (xml::Node x509_data : key_info.children(xml::DSIG.X509Data)) {
                for (xml::Node element : x509_data.children(xml::DSIG.X509Certificate)) {
                    Certificate certificate = read_certificate(element.expect_text());
                    has_x509 = true;
                    certificate.for_signing = for_signing;
                    certificate.for_encryption = for_encryption;

                    // An entity can have one certificate two times, for example one time
                    // for each use. It is in the list one time, with the two uses.
                    bool known = false;
                    for (Certificate &other : role.certificates) {
                        if (other.der == certificate.der) {
                            other.for_signing = other.for_signing || for_signing;
                            other.for_encryption = other.for_encryption || for_encryption;
                            known = true;
                        }
                    }
                    if (!known) {
                        role.certificates.push_back(certificate);
                    }
                }
            }
        }
        if (!has_x509) {
            role.key_descriptors_without_x509++;
        }
    }
}

// Reads the shibmd:Scope values of the role descriptor. saml2int SDP-IDP14.
static void read_scopes(xml::Node role_element, RoleDescriptor &role) {
    for (xml::Node extensions : role_element.children(xml::MD.Extensions)) {
        for (xml::Node scope : extensions.children(xml::SHIBMD.Scope)) {
            role.scopes.push_back(scope.expect_text());
            if (flag(scope, "regexp")) {
                role.scope_regexp = true;
            }
        }
    }
}

// The eidas:SPType in the md:Extensions children of `parent`: nothing if there is none.
// `where` names the parent in a refusal.
static std::optional<SpType> read_sp_type(xml::Node parent, const std::string &where) {
    std::optional<SpType> result;
    for (xml::Node extensions : parent.children(xml::MD.Extensions)) {
        for (xml::Node element : extensions.children(xml::EIDAS.SPType)) {
            if (result.has_value()) {
                throw malformed_error(ErrorDetail::EIDAS,
                                      "the " + where + " has two eidas:SPType elements");
            }
            result = sp_type_from_text(trim(element.expect_text()));
            if (!result.has_value()) {
                throw malformed_error(ErrorDetail::EIDAS, "eidas:SPType must be public or private");
            }
        }
    }
    return result;
}

// Reads the eIDAS extensions: NodeCountry of the role descriptor (eIDAS SAML Message Format
// 4.2), and SPType of the entity descriptor or of the role descriptor. Format 4.1 names no
// level for SPType, and its Connector example has it in the entity descriptor. Two levels
// with different values are refused. `entity_sp_type` is the SPType of the entity descriptor.
static void read_eidas_extensions(std::optional<SpType> entity_sp_type, xml::Node role_element,
                                  RoleDescriptor &role) {
    role.sp_type = read_sp_type(role_element, "role descriptor");
    if (entity_sp_type.has_value()) {
        if (role.sp_type.has_value() && role.sp_type != entity_sp_type) {
            throw malformed_error(ErrorDetail::EIDAS,
                                  "the eidas:SPType of the entity descriptor and of the "
                                  "role descriptor are different");
        }
        role.sp_type = entity_sp_type;
    }
    for (xml::Node extensions : role_element.children(xml::MD.Extensions)) {
        for (xml::Node element : extensions.children(xml::EIDAS.NodeCountry)) {
            if (role.node_country.has_value()) {
                throw malformed_error(ErrorDetail::EIDAS,
                                      "the role descriptor has two eidas:NodeCountry elements");
            }
            std::string country(trim(element.expect_text()));
            bool valid = country.size() == 2 && country[0] >= 'A' && country[0] <= 'Z' &&
                         country[1] >= 'A' && country[1] <= 'Z';
            if (!valid) {
                throw malformed_error(ErrorDetail::EIDAS,
                                      "eidas:NodeCountry is not an ISO 3166-1 alpha-2 code");
            }
            role.node_country = country;
        }
    }
}

// True if a Location or ResponseLocation of the metadata is an http or https URL of 2048
// characters at most: the form `http_url` of the descriptor, which metadata.describe gives.
// The create methods give the location to the caller as the `destination` of a message,
// and the caller puts it in a redirect or in the action of a form: a location with a
// different scheme, such as `javascript:`, must not get there.
static bool is_endpoint_location(std::string_view text) {
    return is_xml_text_within(text, 2048) && is_http_url(text);
}

// Adds the endpoints with the element name `name` to `role`, as endpoints of the kind
// `kind`. An endpoint with a binding that the process does not use is ignored: it is not
// for the process. An endpoint with a binding that the process uses must have a Location,
// and a ResponseLocation if it has one, that is an http or https URL. The metadata is
// invalid if not: the process does not choose a different endpoint in its place, and the
// operator gets the cause.
static void read_endpoints(xml::Node role_element, const xml::Name &name, EndpointKind kind,
                           RoleDescriptor &role) {
    for (xml::Node element : role_element.children(name)) {
        // and_then is transform for a function that gives an optional: no Binding
        // attribute, and a binding that the process does not use, give nothing.
        std::optional<Binding> binding =
            element.attr("Binding").transform(trim).and_then(binding_from_uri);
        if (!binding.has_value()) {
            continue;
        }
        Endpoint endpoint = {
            .kind = kind,
            .binding = binding.value(),
            .location = element.attr("Location").transform(trim).transform(copy_text).value_or(""),
        };
        if (endpoint.location.empty()) {
            throw malformed_error(ErrorDetail::ENDPOINT,
                                  "an endpoint of the metadata has no Location");
        }
        if (!is_endpoint_location(endpoint.location)) {
            throw malformed_error(
                ErrorDetail::ENDPOINT,
                "an endpoint of the metadata has a Location that is not an http or https URL");
        }
        endpoint.response_location =
            element.attr("ResponseLocation").transform(trim).transform(copy_text);
        if (endpoint.response_location.has_value() &&
            !is_endpoint_location(endpoint.response_location.value())) {
            throw malformed_error(ErrorDetail::ENDPOINT,
                                  "an endpoint of the metadata has a ResponseLocation that is "
                                  "not an http or https URL");
        }
        std::optional<std::string> index =
            element.attr("index").transform(trim).transform(copy_text);
        if (index.has_value()) {
            const std::string &text = index.value();
            if (text.empty() || text.size() > 5 ||
                text.find_first_not_of("0123456789") != std::string::npos) {
                throw malformed_error(
                    ErrorDetail::ENDPOINT,
                    "an endpoint of the metadata has an index that is not a number");
            }
            endpoint.index = std::stol(text);
        }
        endpoint.is_default = optional_flag(element, "isDefault");
        role.endpoints.push_back(endpoint);
    }
}

std::vector<xml::Node> saml2_role_elements(xml::Node root, const xml::Name &name) {
    std::vector<xml::Node> elements;
    for (xml::Node child : root.children(name)) {
        std::string protocols = child.attr("protocolSupportEnumeration")
                                    .transform(trim)
                                    .transform(copy_text)
                                    .value_or("");
        if (has_text(split_words(protocols), SAML_PROTOCOL)) {
            elements.push_back(child);
        }
    }
    return elements;
}

xml::Node expect_role_element(xml::Node root, Role role) {
    std::vector<xml::Node> elements;
    // The compiler stops if a role has no `case` here.
    switch (role) {
    case Role::SP:
        elements = saml2_role_elements(root, xml::MD.SPSSODescriptor);
        if (elements.empty()) {
            throw malformed_error(ErrorDetail::NO_ROLE,
                                  "the entity descriptor has no SPSSODescriptor");
        }
        break;
    case Role::IDP:
        elements = saml2_role_elements(root, xml::MD.IDPSSODescriptor);
        if (elements.empty()) {
            throw malformed_error(ErrorDetail::NO_ROLE,
                                  "the entity descriptor has no IDPSSODescriptor");
        }
        break;
    }
    return elements[0];
}

RoleDescriptor read_role_descriptor(xml::Node root, std::optional<Role> role) {
    if (root.name() != xml::MD.EntityDescriptor) {
        throw malformed_error(ErrorDetail::NOT_AN_ENTITY_DESCRIPTOR,
                              "the document is not an md:EntityDescriptor");
    }
    RoleDescriptor result;
    result.entity_id = root.attr("entityID").transform(trim).transform(copy_text).value_or("");
    if (result.entity_id.empty() || result.entity_id.size() > MAX_ENTITY_ID_BYTES) {
        throw malformed_error(ErrorDetail::ENTITY_ID,
                              "the entity descriptor has no correct entityID");
    }

    size_t sp_count = saml2_role_elements(root, xml::MD.SPSSODescriptor).size();
    size_t idp_count = saml2_role_elements(root, xml::MD.IDPSSODescriptor).size();
    if (sp_count > 1 || idp_count > 1) {
        throw malformed_error(ErrorDetail::ROLE, "the entity descriptor has one role two times");
    }

    if (role.has_value()) {
        result.role = role.value();
    } else {
        if (sp_count + idp_count != 1) {
            throw malformed_error(ErrorDetail::ROLE,
                                  "the entity descriptor does not have exactly one role");
        }
        if (sp_count == 1) {
            result.role = Role::SP;
        } else {
            result.role = Role::IDP;
        }
    }

    xml::Node element = expect_role_element(root, result.role);
    if (result.role == Role::SP) {
        result.authn_requests_signed = flag(element, "AuthnRequestsSigned");
        result.want_assertions_signed = flag(element, "WantAssertionsSigned");
        read_endpoints(element, xml::MD.AssertionConsumerService,
                       EndpointKind::ASSERTION_CONSUMER_SERVICE, result);
        read_endpoints(element, xml::MD.SingleLogoutService, EndpointKind::SINGLE_LOGOUT_SERVICE,
                       result);
    } else {
        result.want_authn_requests_signed = flag(element, "WantAuthnRequestsSigned");
        read_endpoints(element, xml::MD.SingleSignOnService, EndpointKind::SINGLE_SIGN_ON_SERVICE,
                       result);
        read_endpoints(element, xml::MD.SingleLogoutService, EndpointKind::SINGLE_LOGOUT_SERVICE,
                       result);
    }
    read_certificates(element, result);
    read_scopes(element, result);
    read_eidas_extensions(read_sp_type(root, "entity descriptor"), element, result);
    return result;
}

std::optional<size_t> default_position(const std::vector<std::optional<bool>> &defaults) {
    for (size_t i = 0; i < defaults.size(); i++) {
        if (defaults[i] == true) {
            return i;
        }
    }
    for (size_t i = 0; i < defaults.size(); i++) {
        if (!defaults[i].has_value()) {
            return i;
        }
    }
    if (defaults.empty()) {
        return std::nullopt;
    }
    return 0;
}

std::optional<Endpoint> default_endpoint(const std::vector<Endpoint> &endpoints) {
    std::vector<std::optional<bool>> defaults;
    for (const Endpoint &endpoint : endpoints) {
        defaults.push_back(endpoint.is_default);
    }
    std::optional<size_t> position = default_position(defaults);
    if (!position.has_value()) {
        return std::nullopt;
    }
    return endpoints[position.value()];
}
