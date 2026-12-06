#include "descriptor_xml.hpp"

#include <cstdint>

#include <openssl/pem.h>
#include <openssl/x509.h>

#include "base64.hpp"
#include "descriptor.hpp"
#include "files.hpp"
#include "handles.hpp"
#include "limits.hpp"
#include "refusal.hpp"
#include "xml/writer.hpp"
#include "xml/xml.hpp"

// The value of protocolSupportEnumeration: SAML 2.0.
static const char SAML_PROTOCOL[] = "urn:oasis:names:tc:SAML:2.0:protocol";

// The binding of idpdisc:DiscoveryResponse.
static const char DISCOVERY_BINDING[] =
    "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol";

// The largest certificate file that resolve_descriptor reads.
static const size_t MAX_CERTIFICATE_FILE_BYTES = size_t{64} * 1024;

// ---- resolve ----

static DescriptorError certificate_error(const std::string &pointer, const std::string &message) {
    return DescriptorError{{.code = "descriptor-CERT-01", .pointer = pointer, .message = message}};
}

// The DER bytes of the one certificate of a PEM text. Nothing if the text does not have
// exactly one certificate.
static std::optional<std::string> der_of_pem(const std::string &pem) {
    Bio input(BIO_new_mem_buf(pem.data(), static_cast<int32_t>(pem.size())));
    if (input == nullptr) {
        return std::nullopt;
    }
    X509Certificate certificate(PEM_read_bio_X509(input.get(), nullptr, nullptr, nullptr));
    if (certificate == nullptr) {
        return std::nullopt;
    }
    X509Certificate second(PEM_read_bio_X509(input.get(), nullptr, nullptr, nullptr));
    if (second != nullptr) {
        return std::nullopt;
    }
    int32_t size = i2d_X509(certificate.get(), nullptr);
    if (size <= 0) {
        return std::nullopt;
    }
    std::string der(static_cast<size_t>(size), '\0');
    uint8_t *position = reinterpret_cast<uint8_t *>(der.data());
    if (i2d_X509(certificate.get(), &position) != size) {
        return std::nullopt;
    }
    return der;
}

// The base64 text of the DER bytes of a certificate file: PEM with one certificate, or DER.
static std::string certificate_base64_of_file(const std::string &path, const std::string &pointer) {
    std::string bytes;
    try {
        bytes = read_file(path, MAX_CERTIFICATE_FILE_BYTES, "the certificate " + path);
    } catch (const StartError &error) {
        throw certificate_error(pointer, error.message);
    }
    std::string der;
    if (bytes.find("-----BEGIN") != std::string::npos) {
        std::optional<std::string> converted = der_of_pem(bytes);
        if (!converted.has_value()) {
            throw certificate_error(pointer, "the file " + path +
                                                 " does not have exactly one PEM certificate");
        }
        der = converted.value();
    } else {
        der = bytes;
    }
    try {
        certificate_from_der(der);
    } catch (const Refusal &) {
        throw certificate_error(pointer, "the file " + path + " is not one X.509 certificate");
    }
    return encode_base64(der);
}

// The certificate of an inline source: the base64 text must be one X.509 certificate.
static void expect_inline_certificate(const CertificateInline &source, const std::string &pointer) {
    std::optional<std::string> der = decode_base64(source.der_base64);
    if (!der.has_value()) {
        throw certificate_error(pointer, "the certificate is not base64 text");
    }
    try {
        certificate_from_der(der.value());
    } catch (const Refusal &) {
        throw certificate_error(pointer, "the certificate is not one X.509 certificate");
    }
}

static CertificateSource resolve_source(const CertificateSource &source,
                                        const std::string &directory, const std::string &pointer) {
    if (const CertificateInline *inline_source = std::get_if<CertificateInline>(&source)) {
        expect_inline_certificate(*inline_source, pointer);
        return source;
    }
    std::string path = std::get<CertificateFile>(source).path;
    if (!path.starts_with("/")) {
        path = directory + "/" + path;
    }
    return CertificateInline{.der_base64 = certificate_base64_of_file(path, pointer)};
}

SamlDescriptor resolve_descriptor(const SamlDescriptor &descriptor, const std::string &directory) {
    SamlDescriptor resolved = descriptor;
    for (size_t i = 0; i < resolved.keys.size(); i++) {
        std::string pointer = "/keys/" + std::to_string(i) + "/certificate";
        DescriptorKey &key = resolved.keys[i];
        if (SigningKey *signing = std::get_if<SigningKey>(&key)) {
            signing->certificate = resolve_source(signing->certificate, directory, pointer);
        } else if (EncryptionKey *encryption = std::get_if<EncryptionKey>(&key)) {
            encryption->certificate = resolve_source(encryption->certificate, directory, pointer);
        } else {
            SigningAndEncryptionKey &both = std::get<SigningAndEncryptionKey>(key);
            both.certificate = resolve_source(both.certificate, directory, pointer);
        }
    }
    return resolved;
}

// ---- write ----

static std::string number_text(int64_t number) {
    return std::to_string(number);
}

static std::string bool_text(bool value) {
    if (value) {
        return "true";
    }
    return "false";
}

static xml::Element localized_text_element(const xml::Name &name, const LocalizedText &text) {
    return {
        .name = name,
        .attributes = {{xml::XML.lang, text.lang}},
        .text = text.text,
    };
}

static xml::Element localized_url_element(const xml::Name &name, const LocalizedUrl &url) {
    return {
        .name = name,
        .attributes = {{xml::XML.lang, url.lang}},
        .text = url.url,
    };
}

// isDefault="true" for the default item of an indexed list, and no attribute for the
// others (SAML Metadata 2.2.3).
static std::optional<std::string> default_attribute(int64_t index, int64_t default_index) {
    if (index == default_index) {
        return "true";
    }
    return std::nullopt;
}

static xml::Element attribute_value_element(const DescriptorAttributeValue &value) {
    if (const TextValue *text = std::get_if<TextValue>(&value)) {
        return {.name = xml::SAML.AttributeValue, .text = text->text};
    }
    const TypedTextValue &typed = std::get<TypedTextValue>(value);
    return {
        .name = xml::SAML.AttributeValue,
        .attributes = {{xml::XSI.type, "xs:" + std::string(xsi_type_name(typed.xsi_type))}},
        .text = typed.text,
    };
}

static xml::Element attribute_element(const DescriptorAttribute &attribute) {
    xml::Element element = {
        .name = xml::SAML.Attribute,
        .attributes =
            {
                {{"Name"}, attribute.name},
                {{"NameFormat"}, attribute.name_format},
                {{"FriendlyName"}, attribute.friendly_name},
            },
    };
    for (const DescriptorAttributeValue &value : attribute.values) {
        element.children.push_back(attribute_value_element(value));
    }
    return element;
}

// The md:EncryptionMethod elements of a key that encrypts: the methods for the data first,
// then the methods for the key, each list in its order. rsa-oaep-sha256 is xmlenc11#rsa-oaep
// with SHA-256 and MGF1 with SHA-256.
static std::vector<xml::Element> encryption_method_elements(const DescriptorKey &key) {
    std::vector<xml::Element> elements;
    for (EncryptionMethod method : key_content_encryption_methods(key)) {
        elements.push_back({
            .name = xml::MD.EncryptionMethod,
            .attributes = {{{"Algorithm"}, std::string(encryption_method_uri(method))}},
        });
    }
    for (KeyTransportAlgorithm method : key_transport_methods(key)) {
        if (method == KeyTransportAlgorithm::RSA_OAEP_SHA256) {
            xml::Element digest = {
                .name = xml::DSIG.DigestMethod,
                .attributes = {{{"Algorithm"},
                                std::string(digest_method_uri(DigestMethod::SHA256))}},
            };
            xml::Element mgf = {
                .name = xml::XENC11.MGF,
                .attributes = {{{"Algorithm"}, std::string(mgf_method_uri(MGFMethod::SHA256))}},
            };
            elements.push_back({
                .name = xml::MD.EncryptionMethod,
                .attributes = {{{"Algorithm"}, "http://www.w3.org/2009/xmlenc11#rsa-oaep"}},
                .children = {digest, mgf},
            });
        } else {
            elements.push_back({
                .name = xml::MD.EncryptionMethod,
                .attributes = {{{"Algorithm"}, "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"}},
            });
        }
    }
    return elements;
}

static xml::Element key_descriptor_element(const DescriptorKey &key) {
    const CertificateSource &source = key_certificate(key);
    const CertificateInline *inline_source = std::get_if<CertificateInline>(&source);
    if (inline_source == nullptr) {
        throw internal_error("descriptor", "the descriptor has a certificate that is not resolved");
    }
    xml::Element certificate = {.name = xml::DSIG.X509Certificate,
                                .text = inline_source->der_base64};
    xml::Element data = {.name = xml::DSIG.X509Data, .children = {certificate}};
    xml::Element key_info = {.name = xml::DSIG.KeyInfo, .children = {data}};
    xml::Element element = {.name = xml::MD.KeyDescriptor, .children = {key_info}};
    if (std::holds_alternative<SigningKey>(key)) {
        element.attributes = {{{"use"}, "signing"}};
    } else if (std::holds_alternative<EncryptionKey>(key)) {
        element.attributes = {{{"use"}, "encryption"}};
    }
    for (const xml::Element &method : encryption_method_elements(key)) {
        element.children.push_back(method);
    }
    return element;
}

// The text of mdui:Keywords: the words with a space between them, and '+' in the place of a
// space in a word.
static std::string keywords_text(const std::vector<std::string> &words) {
    std::string text;
    for (const std::string &word : words) {
        if (!text.empty()) {
            text += ' ';
        }
        for (char character : word) {
            if (character == ' ') {
                text += '+';
            } else {
                text += character;
            }
        }
    }
    return text;
}

static xml::Element ui_info_element(const UiInfo &info) {
    xml::Element element = {.name = xml::MDUI.UIInfo};
    for (const LocalizedText &text : info.display_names) {
        element.children.push_back(localized_text_element(xml::MDUI.DisplayName, text));
    }
    for (const LocalizedText &text : info.descriptions) {
        element.children.push_back(localized_text_element(xml::MDUI.Description, text));
    }
    for (const Keywords &keywords : info.keywords) {
        element.children.push_back({
            .name = xml::MDUI.Keywords,
            .attributes = {{xml::XML.lang, keywords.lang}},
            .text = keywords_text(keywords.words),
        });
    }
    for (const Logo &logo : info.logos) {
        element.children.push_back({
            .name = xml::MDUI.Logo,
            .attributes =
                {
                    {{"height"}, number_text(logo.height_pixels)},
                    {{"width"}, number_text(logo.width_pixels)},
                    {xml::XML.lang, logo.lang},
                },
            .text = logo.url,
        });
    }
    for (const LocalizedUrl &url : info.information_urls) {
        element.children.push_back(localized_url_element(xml::MDUI.InformationURL, url));
    }
    for (const LocalizedUrl &url : info.privacy_statement_urls) {
        element.children.push_back(localized_url_element(xml::MDUI.PrivacyStatementURL, url));
    }
    return element;
}

static xml::Element disco_hints_element(const DiscoHints &hints) {
    xml::Element element = {.name = xml::MDUI.DiscoHints};
    for (const std::string &hint : hints.ip_hints) {
        element.children.push_back({.name = xml::MDUI.IPHint, .text = hint});
    }
    for (const std::string &hint : hints.domain_hints) {
        element.children.push_back({.name = xml::MDUI.DomainHint, .text = hint});
    }
    for (const std::string &hint : hints.geolocation_hints) {
        element.children.push_back({.name = xml::MDUI.GeolocationHint, .text = hint});
    }
    return element;
}

// An extension element as content with names of the caller. The writer gives each
// namespace a prefix "x" and a number; the schema refuses a value with such a prefix. The
// function calls itself for each level: the decoder limits the levels to 4.
static CallerElement extension_caller_element(const ExtensionElement &element) {
    CallerElement result = {.namespace_uri = element.namespace_uri, .name = element.name};
    for (const std::pair<const std::string, std::string> &attribute : element.attributes) {
        const std::string &name = attribute.first;
        if (name.starts_with("{")) {
            size_t close = name.find('}');
            result.attributes.push_back({
                .namespace_uri = name.substr(1, close - 1),
                .name = name.substr(close + 1),
                .value = attribute.second,
            });
        } else {
            result.attributes.push_back({.name = name, .value = attribute.second});
        }
    }
    if (const TextContent *text = std::get_if<TextContent>(&element.content)) {
        result.children.push_back(CallerText{.text = text->text});
    }
    if (const ElementsContent *children = std::get_if<ElementsContent>(&element.content)) {
        for (const ExtensionElement &child : children->elements) {
            result.children.push_back(
                std::make_shared<CallerElement>(extension_caller_element(child)));
        }
    }
    return result;
}

static void add_extensions(xml::Element &extensions,
                           const std::vector<ExtensionElement> &elements) {
    for (const ExtensionElement &element : elements) {
        extensions.caller_content.push_back(
            std::make_shared<CallerElement>(extension_caller_element(element)));
    }
}

static bool has_content(const xml::Element &element) {
    return !element.children.empty() || !element.caller_content.empty();
}

// md:Extensions of the role descriptor.
static xml::Element role_extensions_element(const SamlDescriptor &descriptor) {
    xml::Element extensions = {.name = xml::MD.Extensions};
    if (descriptor.ui_info.has_value()) {
        extensions.children.push_back(ui_info_element(descriptor.ui_info.value()));
    }
    std::optional<std::string> node_country;
    if (const SpRole *sp = std::get_if<SpRole>(&descriptor.role)) {
        if (sp->discovery_responses.has_value()) {
            const DiscoveryResponses &responses = sp->discovery_responses.value();
            for (const DiscoveryResponse &endpoint : responses.endpoints) {
                extensions.children.push_back({
                    .name = xml::IDPDISC.DiscoveryResponse,
                    .attributes =
                        {
                            {{"Binding"}, DISCOVERY_BINDING},
                            {{"Location"}, endpoint.location},
                            {{"index"}, number_text(endpoint.index)},
                            {{"isDefault"},
                             default_attribute(endpoint.index, responses.default_index)},
                        },
                });
            }
        }
        if (sp->eidas.has_value()) {
            node_country = sp->eidas.value().node_country;
        }
    } else {
        const IdpRole &idp = std::get<IdpRole>(descriptor.role);
        if (idp.disco_hints.has_value()) {
            extensions.children.push_back(disco_hints_element(idp.disco_hints.value()));
        }
        for (const Scope &scope : idp.scopes) {
            if (const LiteralScope *literal = std::get_if<LiteralScope>(&scope)) {
                extensions.children.push_back({
                    .name = xml::SHIBMD.Scope,
                    .attributes = {{{"regexp"}, "false"}},
                    .text = literal->value,
                });
            } else {
                extensions.children.push_back({
                    .name = xml::SHIBMD.Scope,
                    .attributes = {{{"regexp"}, "true"}},
                    .text = std::get<RegexpScope>(scope).pattern,
                });
            }
        }
        if (idp.eidas.has_value()) {
            node_country = idp.eidas.value().node_country;
        }
    }
    if (node_country.has_value()) {
        extensions.children.push_back({.name = xml::EIDAS.NodeCountry, .text = node_country});
    }
    add_extensions(extensions, descriptor.role_extensions);
    return extensions;
}

static xml::Element single_logout_element(const SingleLogoutService &service) {
    return {
        .name = xml::MD.SingleLogoutService,
        .attributes =
            {
                {{"Binding"}, std::string(binding_uri(service.binding))},
                {{"Location"}, service.location},
                {{"ResponseLocation"}, service.response_location},
            },
    };
}

static xml::Element attribute_consuming_service_element(const AttributeConsumingService &service,
                                                        int64_t default_index) {
    xml::Element element = {
        .name = xml::MD.AttributeConsumingService,
        .attributes =
            {
                {{"index"}, number_text(service.index)},
                {{"isDefault"}, default_attribute(service.index, default_index)},
            },
    };
    for (const LocalizedText &text : service.names) {
        element.children.push_back(localized_text_element(xml::MD.ServiceName, text));
    }
    for (const LocalizedText &text : service.descriptions) {
        element.children.push_back(localized_text_element(xml::MD.ServiceDescription, text));
    }
    for (const RequestedAttribute &attribute : service.requested_attributes) {
        xml::Element requested = {
            .name = xml::MD.RequestedAttribute,
            .attributes =
                {
                    {{"Name"}, attribute.name},
                    {{"NameFormat"}, attribute.name_format},
                    {{"FriendlyName"}, attribute.friendly_name},
                    {{"isRequired"}, bool_text(attribute.is_required)},
                },
        };
        for (const DescriptorAttributeValue &value : attribute.values) {
            requested.children.push_back(attribute_value_element(value));
        }
        element.children.push_back(requested);
    }
    return element;
}

// The role descriptor, with its children in the order of the XML schema.
static xml::Element role_element(const SamlDescriptor &descriptor) {
    const SpRole *sp = std::get_if<SpRole>(&descriptor.role);
    xml::Element role = {.name = xml::MD.IDPSSODescriptor};
    if (sp != nullptr) {
        role.name = xml::MD.SPSSODescriptor;
        role.attributes = {
            {{"protocolSupportEnumeration"}, SAML_PROTOCOL},
            {{"AuthnRequestsSigned"}, bool_text(sp->authn_requests_signed)},
            {{"WantAssertionsSigned"}, bool_text(sp->want_assertions_signed)},
        };
    } else {
        role.attributes = {
            {{"protocolSupportEnumeration"}, SAML_PROTOCOL},
            {{"WantAuthnRequestsSigned"},
             bool_text(std::get<IdpRole>(descriptor.role).want_authn_requests_signed)},
        };
    }
    xml::Element extensions = role_extensions_element(descriptor);
    if (has_content(extensions)) {
        role.children.push_back(extensions);
    }
    for (const DescriptorKey &key : descriptor.keys) {
        role.children.push_back(key_descriptor_element(key));
    }
    for (const SingleLogoutService &service : descriptor.single_logout_services) {
        role.children.push_back(single_logout_element(service));
    }
    for (const std::string &format : descriptor.name_id_formats) {
        role.children.push_back({.name = xml::MD.NameIDFormat, .text = format});
    }
    if (sp != nullptr) {
        const AssertionConsumerServices &services = sp->assertion_consumer_services;
        for (const AssertionConsumerService &endpoint : services.endpoints) {
            role.children.push_back({
                .name = xml::MD.AssertionConsumerService,
                .attributes =
                    {
                        {{"Binding"}, std::string(binding_uri(Binding::POST))},
                        {{"Location"}, endpoint.location},
                        {{"index"}, number_text(endpoint.index)},
                        {{"isDefault"}, default_attribute(endpoint.index, services.default_index)},
                    },
            });
        }
        if (sp->attribute_consuming_services.has_value()) {
            const AttributeConsumingServices &consuming = sp->attribute_consuming_services.value();
            for (const AttributeConsumingService &service : consuming.services) {
                role.children.push_back(
                    attribute_consuming_service_element(service, consuming.default_index));
            }
        }
        return role;
    }
    const IdpRole &idp = std::get<IdpRole>(descriptor.role);
    for (const SingleSignOnService &service : idp.single_sign_on_services) {
        role.children.push_back({
            .name = xml::MD.SingleSignOnService,
            .attributes =
                {
                    {{"Binding"}, std::string(binding_uri(service.binding))},
                    {{"Location"}, service.location},
                },
        });
    }
    for (const DescriptorAttribute &attribute : idp.attributes) {
        role.children.push_back(attribute_element(attribute));
    }
    return role;
}

// md:Extensions of the entity descriptor.
static xml::Element entity_extensions_element(const SamlDescriptor &descriptor) {
    xml::Element extensions = {.name = xml::MD.Extensions};
    if (descriptor.registration.has_value()) {
        const Registration &registration = descriptor.registration.value();
        xml::Element element = {
            .name = xml::MDRPI.RegistrationInfo,
            .attributes =
                {
                    {{"registrationAuthority"}, registration.authority},
                    {{"registrationInstant"}, registration.instant},
                },
        };
        for (const LocalizedUrl &policy : registration.policies) {
            element.children.push_back(
                localized_url_element(xml::MDRPI.RegistrationPolicy, policy));
        }
        extensions.children.push_back(element);
    }
    if (const SpRole *sp = std::get_if<SpRole>(&descriptor.role)) {
        if (sp->eidas.has_value() && sp->eidas.value().sp_type.has_value()) {
            extensions.children.push_back({
                .name = xml::EIDAS.SPType,
                .text = std::string(sp_type_text(sp->eidas.value().sp_type.value())),
            });
        }
    }
    if (!descriptor.entity_attributes.empty()) {
        xml::Element attributes = {.name = xml::MDATTR.EntityAttributes};
        for (const DescriptorAttribute &attribute : descriptor.entity_attributes) {
            attributes.children.push_back(attribute_element(attribute));
        }
        extensions.children.push_back(attributes);
    }
    if (descriptor.algorithm_support.has_value()) {
        const AlgorithmSupport &support = descriptor.algorithm_support.value();
        for (DigestMethod method : support.digest_methods) {
            extensions.children.push_back({
                .name = xml::ALG.DigestMethod,
                .attributes = {{{"Algorithm"}, std::string(digest_method_uri(method))}},
            });
        }
        for (const SigningMethodSupport &method : support.signing_methods) {
            extensions.children.push_back({
                .name = xml::ALG.SigningMethod,
                .attributes =
                    {
                        {{"Algorithm"}, std::string(signature_method_uri(method.method))},
                        {{"MinKeySize"}, method.min_key_bits.transform(number_text)},
                        {{"MaxKeySize"}, method.max_key_bits.transform(number_text)},
                    },
            });
        }
    }
    add_extensions(extensions, descriptor.entity_extensions);
    return extensions;
}

static xml::Element contact_element(const Contact &contact) {
    xml::Element element = {
        .name = xml::MD.ContactPerson,
        .attributes = {{{"contactType"}, std::string(contact_type_text(contact.type))}},
    };
    if (contact.company.has_value()) {
        element.children.push_back({.name = xml::MD.Company, .text = contact.company});
    }
    if (contact.given_name.has_value()) {
        element.children.push_back({.name = xml::MD.GivenName, .text = contact.given_name});
    }
    if (contact.sur_name.has_value()) {
        element.children.push_back({.name = xml::MD.SurName, .text = contact.sur_name});
    }
    for (const std::string &address : contact.email_addresses) {
        element.children.push_back({.name = xml::MD.EmailAddress, .text = address});
    }
    for (const std::string &number : contact.telephone_numbers) {
        element.children.push_back({.name = xml::MD.TelephoneNumber, .text = number});
    }
    return element;
}

xml::Doc write_descriptor(const SamlDescriptor &descriptor, const DescriptorIssuance &issuance) {
    xml::Element root = {
        .name = xml::MD.EntityDescriptor,
        .attributes =
            {
                {{"entityID"}, descriptor.entity_id},
                {{"validUntil"}, issuance.valid_until},
            },
        // The fixed prefixes. xs is for the value of xsi:type: the signature names it in
        // its PrefixList.
        .namespaces =
            {
                {"md", xml::NS_METADATA},
                {"ds", xml::NS_DSIG},
                {"saml", xml::NS_SAML},
                {"xsi", xml::NS_XSI},
                {"xs", xml::NS_XS},
                {"alg", xml::NS_ALG},
                {"mdattr", xml::NS_MDATTR},
                {"mdrpi", xml::NS_MDRPI},
                {"mdui", xml::NS_MDUI},
                {"shibmd", xml::NS_SHIBMD},
                {"eidas", xml::NS_EIDAS},
                {"idpdisc", xml::NS_IDPDISC},
                {"xenc11", xml::NS_XENC11},
            },
    };
    xml::Element extensions = entity_extensions_element(descriptor);
    if (has_content(extensions)) {
        root.children.push_back(extensions);
    }
    root.children.push_back(role_element(descriptor));
    if (descriptor.organization.has_value()) {
        const Organization &organization = descriptor.organization.value();
        xml::Element element = {.name = xml::MD.Organization};
        for (const LocalizedText &text : organization.names) {
            element.children.push_back(localized_text_element(xml::MD.OrganizationName, text));
        }
        for (const LocalizedText &text : organization.display_names) {
            element.children.push_back(
                localized_text_element(xml::MD.OrganizationDisplayName, text));
        }
        for (const LocalizedUrl &url : organization.urls) {
            element.children.push_back(localized_url_element(xml::MD.OrganizationURL, url));
        }
        root.children.push_back(element);
    }
    for (const Contact &contact : descriptor.contacts) {
        root.children.push_back(contact_element(contact));
    }
    return xml::build_document(root);
}

// ---- the check of the start and of metadata.self ----

std::optional<std::string> descriptor_self_problem(const std::string &xml,
                                                   const SamlDescriptor &resolved,
                                                   const DescriptorIssuance &issuance) {
    ReadDescriptor read;
    try {
        xml::Doc document = xml::parse_own(xml, MAX_METADATA_BYTES);
        read = read_descriptor(xml::root_of(document.get()), resolved.conforms_to);
    } catch (const DescriptorError &error) {
        return "the strict reader refuses the XML of the descriptor: " + error.problem.code + ": " +
               error.problem.message;
    } catch (const Refusal &refusal) {
        return "the XML of the descriptor cannot be parsed: " + refusal.message;
    }
    if (read.descriptor != resolved) {
        return std::string("the strict reader gives a different descriptor from the XML of the "
                           "descriptor");
    }
    bool same_issuance = read.issuance.valid_until == issuance.valid_until &&
                         read.issuance.cache_duration == issuance.cache_duration &&
                         read.issuance.id == issuance.id &&
                         read.issuance.signed_root == issuance.signed_root;
    if (!same_issuance) {
        return std::string("the strict reader gives different issuance data from the XML of the "
                           "descriptor");
    }
    return std::nullopt;
}
