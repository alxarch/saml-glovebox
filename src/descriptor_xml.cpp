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

static DescriptorCertificate resolve_certificate(const DescriptorCertificate &certificate,
                                                 const std::string &directory,
                                                 const std::string &pointer) {
    switch (source_of(certificate)) {
    case CertificateInline::source:
        expect_inline_certificate(std::get<CertificateInline>(certificate), pointer);
        return certificate;
    case CertificateFile::source: {
        std::string path = std::get<CertificateFile>(certificate).path;
        if (!path.starts_with("/")) {
            path = directory + "/" + path;
        }
        return CertificateInline{.der_base64 = certificate_base64_of_file(path, pointer)};
    }
    }
}

// The keys with each certificate resolved.
static std::vector<DescriptorKey> resolve_keys(const std::vector<DescriptorKey> &keys,
                                               const std::string &directory) {
    std::vector<DescriptorKey> resolved = keys;
    for (size_t i = 0; i < resolved.size(); i++) {
        std::string pointer = "/keys/" + std::to_string(i) + "/certificate";
        DescriptorKey &key = resolved[i];
        switch (use_of(key)) {
        case SigningKey::use: {
            SigningKey &signing = std::get<SigningKey>(key);
            signing.certificate = resolve_certificate(signing.certificate, directory, pointer);
            break;
        }
        case EncryptionKey::use: {
            EncryptionKey &encryption = std::get<EncryptionKey>(key);
            encryption.certificate =
                resolve_certificate(encryption.certificate, directory, pointer);
            break;
        }
        case SigningAndEncryptionKey::use: {
            SigningAndEncryptionKey &both = std::get<SigningAndEncryptionKey>(key);
            both.certificate = resolve_certificate(both.certificate, directory, pointer);
            break;
        }
        }
    }
    return resolved;
}

SamlDescriptor resolve_descriptor(const SamlDescriptor &descriptor, const std::string &directory) {
    SamlDescriptor resolved = descriptor;
    switch (role_of(resolved.form)) {
    case SpDescriptor::role: {
        SpDescriptor &sp = std::get<SpDescriptor>(resolved.form);
        sp.keys = resolve_keys(sp.keys, directory);
        break;
    }
    case IdpDescriptor::role: {
        IdpDescriptor &idp = std::get<IdpDescriptor>(resolved.form);
        idp.keys = resolve_keys(idp.keys, directory);
        break;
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
    switch (type_of(value)) {
    case TextValue::type:
        return {.name = xml::SAML.AttributeValue, .text = std::get<TextValue>(value).text};
    case TypedTextValue::type: {
        const TypedTextValue &typed = std::get<TypedTextValue>(value);
        return {
            .name = xml::SAML.AttributeValue,
            .attributes = {{xml::XSI.type,
                            "xs:" + std::string(xsi_type_name(typed.xsi_type.name))}},
            .text = typed.text,
        };
    }
    }
}

// A saml:Attribute with its values.
static xml::Element attribute_element(const std::string &name,
                                      const std::optional<std::string> &name_format,
                                      const std::optional<std::string> &friendly_name,
                                      const std::vector<DescriptorAttributeValue> &values) {
    xml::Element element = {
        .name = xml::SAML.Attribute,
        .attributes =
            {
                {{"Name"}, name},
                {{"NameFormat"}, name_format},
                {{"FriendlyName"}, friendly_name},
            },
    };
    for (const DescriptorAttributeValue &value : values) {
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

// The base64 text of the DER bytes of a resolved certificate. Throws an internal error for
// a certificate of a file: the caller resolves the descriptor first.
static std::string resolved_der_base64(const DescriptorCertificate &certificate) {
    switch (source_of(certificate)) {
    case CertificateFile::source:
        throw internal_error("descriptor", "the descriptor has a certificate that is not resolved");
    case CertificateInline::source:
        return std::get<CertificateInline>(certificate).der_base64;
    }
}

// The attribute `use` of an md:KeyDescriptor: none for a key with the two uses.
static std::optional<std::string> key_use_attribute(const DescriptorKey &key) {
    switch (use_of(key)) {
    case SigningKey::use:
        return "signing";
    case EncryptionKey::use:
        return "encryption";
    case SigningAndEncryptionKey::use:
        return std::nullopt;
    }
}

static xml::Element key_descriptor_element(const DescriptorKey &key) {
    xml::Element certificate = {.name = xml::DSIG.X509Certificate,
                                .text = resolved_der_base64(key_certificate(key))};
    xml::Element data = {.name = xml::DSIG.X509Data, .children = {certificate}};
    xml::Element key_info = {.name = xml::DSIG.KeyInfo, .children = {data}};
    xml::Element element = {
        .name = xml::MD.KeyDescriptor,
        .attributes = {{{"use"}, key_use_attribute(key)}},
        .children = {key_info},
    };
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
    for (const LocalizedText &text : info.display_names.value_or(std::vector<LocalizedText>{})) {
        element.children.push_back(localized_text_element(xml::MDUI.DisplayName, text));
    }
    for (const LocalizedText &text : info.descriptions.value_or(std::vector<LocalizedText>{})) {
        element.children.push_back(localized_text_element(xml::MDUI.Description, text));
    }
    for (const Keywords &keywords : info.keywords.value_or(std::vector<Keywords>{})) {
        element.children.push_back({
            .name = xml::MDUI.Keywords,
            .attributes = {{xml::XML.lang, keywords.lang}},
            .text = keywords_text(keywords.words),
        });
    }
    for (const Logo &logo : info.logos.value_or(std::vector<Logo>{})) {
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
    for (const LocalizedUrl &url : info.information_urls.value_or(std::vector<LocalizedUrl>{})) {
        element.children.push_back(localized_url_element(xml::MDUI.InformationURL, url));
    }
    for (const LocalizedUrl &url :
         info.privacy_statement_urls.value_or(std::vector<LocalizedUrl>{})) {
        element.children.push_back(localized_url_element(xml::MDUI.PrivacyStatementURL, url));
    }
    return element;
}

static xml::Element disco_hints_element(const DiscoHints &hints) {
    xml::Element element = {.name = xml::MDUI.DiscoHints};
    for (const std::string &hint : hints.ip_hints.value_or(std::vector<std::string>{})) {
        element.children.push_back({.name = xml::MDUI.IPHint, .text = hint});
    }
    for (const std::string &hint : hints.domain_hints.value_or(std::vector<std::string>{})) {
        element.children.push_back({.name = xml::MDUI.DomainHint, .text = hint});
    }
    for (const std::string &hint : hints.geolocation_hints.value_or(std::vector<std::string>{})) {
        element.children.push_back({.name = xml::MDUI.GeolocationHint, .text = hint});
    }
    return element;
}

// An extension element as content with names of the caller, with its attributes and with
// no content. The writer gives each namespace a prefix "x" and a number; the schema refuses
// a value with such a prefix.
static CallerElement caller_element(const std::string &namespace_uri, const std::string &name,
                                    const std::optional<ExtensionAttributes> &attributes) {
    CallerElement result = {.namespace_uri = namespace_uri, .name = name};
    for (const std::pair<const std::string, std::string> &attribute :
         attributes.value_or(ExtensionAttributes{})) {
        const std::string &attribute_name = attribute.first;
        if (attribute_name.starts_with("{")) {
            size_t close = attribute_name.find('}');
            result.attributes.push_back({
                .namespace_uri = attribute_name.substr(1, close - 1),
                .name = attribute_name.substr(close + 1),
                .value = attribute.second,
            });
        } else {
            result.attributes.push_back({.name = attribute_name, .value = attribute.second});
        }
    }
    return result;
}

// An extension element with text.
static CallerElement caller_text_element(const std::string &namespace_uri, const std::string &name,
                                         const std::optional<ExtensionAttributes> &attributes,
                                         const std::string &text) {
    CallerElement result = caller_element(namespace_uri, name, attributes);
    result.children.push_back(CallerText{.text = text});
    return result;
}

// One function for each level of the extension element: the schema has four levels.
static CallerElement extension_caller_element_4(const ExtensionElement4 &element) {
    switch (content_of_4(element)) {
    case ExtensionLeafEmpty::content: {
        const ExtensionLeafEmpty &empty = std::get<ExtensionLeafEmpty>(element);
        return caller_element(empty.namespace_uri, empty.name, empty.attributes);
    }
    case ExtensionLeafText::content: {
        const ExtensionLeafText &text = std::get<ExtensionLeafText>(element);
        return caller_text_element(text.namespace_uri, text.name, text.attributes, text.text);
    }
    }
}

static CallerElement extension_caller_element_3(const ExtensionElement3 &element) {
    switch (content_of_3(element)) {
    case ExtensionEmpty::content: {
        const ExtensionEmpty &empty = std::get<ExtensionEmpty>(element);
        return caller_element(empty.namespace_uri, empty.name, empty.attributes);
    }
    case ExtensionText::content: {
        const ExtensionText &text = std::get<ExtensionText>(element);
        return caller_text_element(text.namespace_uri, text.name, text.attributes, text.text);
    }
    case ExtensionElements3::content: {
        const ExtensionElements3 &parent = std::get<ExtensionElements3>(element);
        CallerElement result = caller_element(parent.namespace_uri, parent.name, parent.attributes);
        for (const ExtensionElement4 &child : parent.elements) {
            result.children.push_back(
                std::make_shared<CallerElement>(extension_caller_element_4(child)));
        }
        return result;
    }
    }
}

static CallerElement extension_caller_element_2(const ExtensionElement2 &element) {
    switch (content_of_2(element)) {
    case ExtensionEmpty::content: {
        const ExtensionEmpty &empty = std::get<ExtensionEmpty>(element);
        return caller_element(empty.namespace_uri, empty.name, empty.attributes);
    }
    case ExtensionText::content: {
        const ExtensionText &text = std::get<ExtensionText>(element);
        return caller_text_element(text.namespace_uri, text.name, text.attributes, text.text);
    }
    case ExtensionElements2::content: {
        const ExtensionElements2 &parent = std::get<ExtensionElements2>(element);
        CallerElement result = caller_element(parent.namespace_uri, parent.name, parent.attributes);
        for (const ExtensionElement3 &child : parent.elements) {
            result.children.push_back(
                std::make_shared<CallerElement>(extension_caller_element_3(child)));
        }
        return result;
    }
    }
}

static CallerElement extension_caller_element_1(const ExtensionElement1 &element) {
    switch (content_of_1(element)) {
    case ExtensionEmpty::content: {
        const ExtensionEmpty &empty = std::get<ExtensionEmpty>(element);
        return caller_element(empty.namespace_uri, empty.name, empty.attributes);
    }
    case ExtensionText::content: {
        const ExtensionText &text = std::get<ExtensionText>(element);
        return caller_text_element(text.namespace_uri, text.name, text.attributes, text.text);
    }
    case ExtensionElements1::content: {
        const ExtensionElements1 &parent = std::get<ExtensionElements1>(element);
        CallerElement result = caller_element(parent.namespace_uri, parent.name, parent.attributes);
        for (const ExtensionElement2 &child : parent.elements) {
            result.children.push_back(
                std::make_shared<CallerElement>(extension_caller_element_2(child)));
        }
        return result;
    }
    }
}

static void add_extensions(xml::Element &extensions,
                           const std::optional<std::vector<ExtensionElement1>> &elements) {
    for (const ExtensionElement1 &element : elements.value_or(std::vector<ExtensionElement1>{})) {
        extensions.caller_content.push_back(
            std::make_shared<CallerElement>(extension_caller_element_1(element)));
    }
}

static bool has_content(const xml::Element &element) {
    return !element.children.empty() || !element.caller_content.empty();
}

static xml::Element scope_element(const Scope &scope) {
    switch (match_of(scope)) {
    case LiteralScope::match:
        return {
            .name = xml::SHIBMD.Scope,
            .attributes = {{{"regexp"}, "false"}},
            .text = std::get<LiteralScope>(scope).value,
        };
    case RegexpScope::match:
        return {
            .name = xml::SHIBMD.Scope,
            .attributes = {{{"regexp"}, "true"}},
            .text = std::get<RegexpScope>(scope).pattern,
        };
    }
}

// The children of md:Extensions of the role descriptor of a service provider, after
// mdui:UIInfo.
static void add_sp_role_extensions(xml::Element &extensions, const SpDescriptor &sp) {
    if (sp.discovery_responses.has_value()) {
        const DiscoveryResponses &responses = sp.discovery_responses.value();
        for (const DiscoveryResponse &endpoint : responses.endpoints) {
            extensions.children.push_back({
                .name = xml::IDPDISC.DiscoveryResponse,
                .attributes =
                    {
                        {{"Binding"}, DISCOVERY_BINDING},
                        {{"Location"}, endpoint.location},
                        {{"index"}, number_text(endpoint.index)},
                        {{"isDefault"}, default_attribute(endpoint.index, responses.default_index)},
                    },
            });
        }
    }
    if (sp.eidas.has_value() && sp.eidas.value().node_country.has_value()) {
        extensions.children.push_back(
            {.name = xml::EIDAS.NodeCountry, .text = sp.eidas.value().node_country});
    }
}

// The children of md:Extensions of the role descriptor of an identity provider, after
// mdui:UIInfo.
static void add_idp_role_extensions(xml::Element &extensions, const IdpDescriptor &idp) {
    if (idp.disco_hints.has_value()) {
        extensions.children.push_back(disco_hints_element(idp.disco_hints.value()));
    }
    for (const Scope &scope : idp.scopes.value_or(std::vector<Scope>{})) {
        extensions.children.push_back(scope_element(scope));
    }
    if (idp.eidas.has_value()) {
        extensions.children.push_back(
            {.name = xml::EIDAS.NodeCountry, .text = idp.eidas.value().node_country});
    }
}

// md:Extensions of the role descriptor.
static xml::Element role_extensions_element(const SamlForm &form) {
    xml::Element extensions = {.name = xml::MD.Extensions};
    const std::optional<UiInfo> &ui_info = ui_info_of(form);
    if (ui_info.has_value()) {
        extensions.children.push_back(ui_info_element(ui_info.value()));
    }
    switch (role_of(form)) {
    case SpDescriptor::role:
        add_sp_role_extensions(extensions, std::get<SpDescriptor>(form));
        break;
    case IdpDescriptor::role:
        add_idp_role_extensions(extensions, std::get<IdpDescriptor>(form));
        break;
    }
    add_extensions(extensions, role_extensions_of(form));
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
    for (const LocalizedText &text : service.descriptions.value_or(std::vector<LocalizedText>{})) {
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
        for (const DescriptorAttributeValue &value :
             attribute.values.value_or(std::vector<DescriptorAttributeValue>{})) {
            requested.children.push_back(attribute_value_element(value));
        }
        element.children.push_back(requested);
    }
    return element;
}

// The children of a role descriptor that the two roles have, in the order of the XML
// schema: md:Extensions, md:KeyDescriptor, md:SingleLogoutService, md:NameIDFormat.
static void add_common_role_children(xml::Element &role, const SamlForm &form) {
    xml::Element extensions = role_extensions_element(form);
    if (has_content(extensions)) {
        role.children.push_back(extensions);
    }
    for (const DescriptorKey &key : keys_of(form)) {
        role.children.push_back(key_descriptor_element(key));
    }
    for (const SingleLogoutService &service :
         single_logout_services_of(form).value_or(std::vector<SingleLogoutService>{})) {
        role.children.push_back(single_logout_element(service));
    }
    for (const std::string &format :
         name_id_formats_of(form).value_or(std::vector<std::string>{})) {
        role.children.push_back({.name = xml::MD.NameIDFormat, .text = format});
    }
}

// md:SPSSODescriptor, with its children in the order of the XML schema.
static xml::Element sp_role_element(const SamlForm &form, const SpDescriptor &sp) {
    xml::Element role = {
        .name = xml::MD.SPSSODescriptor,
        .attributes =
            {
                {{"protocolSupportEnumeration"}, SAML_PROTOCOL},
                {{"AuthnRequestsSigned"}, bool_text(sp.authn_requests_signed)},
                {{"WantAssertionsSigned"}, bool_text(sp.want_assertions_signed)},
            },
    };
    add_common_role_children(role, form);
    const AssertionConsumerServices &services = sp.assertion_consumer_services;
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
    if (sp.attribute_consuming_services.has_value()) {
        const AttributeConsumingServices &consuming = sp.attribute_consuming_services.value();
        for (const AttributeConsumingService &service : consuming.services) {
            role.children.push_back(
                attribute_consuming_service_element(service, consuming.default_index));
        }
    }
    return role;
}

// md:IDPSSODescriptor, with its children in the order of the XML schema.
static xml::Element idp_role_element(const SamlForm &form, const IdpDescriptor &idp) {
    xml::Element role = {
        .name = xml::MD.IDPSSODescriptor,
        .attributes =
            {
                {{"protocolSupportEnumeration"}, SAML_PROTOCOL},
                {{"WantAuthnRequestsSigned"}, bool_text(idp.want_authn_requests_signed)},
            },
    };
    add_common_role_children(role, form);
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
    for (const AttributeDeclaration &attribute :
         idp.attributes.value_or(std::vector<AttributeDeclaration>{})) {
        role.children.push_back(
            attribute_element(attribute.name, attribute.name_format, attribute.friendly_name,
                              attribute.values.value_or(std::vector<DescriptorAttributeValue>{})));
    }
    return role;
}

// The role descriptor.
static xml::Element role_element(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return sp_role_element(form, std::get<SpDescriptor>(form));
    case IdpDescriptor::role:
        return idp_role_element(form, std::get<IdpDescriptor>(form));
    }
}

// The eidas:SPType of a service provider, or nothing.
static std::optional<SpType> sp_type_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role: {
        const std::optional<SpEidas> &eidas = std::get<SpDescriptor>(form).eidas;
        if (eidas.has_value()) {
            return eidas.value().sp_type;
        }
        return std::nullopt;
    }
    case IdpDescriptor::role:
        return std::nullopt;
    }
}

// md:Extensions of the entity descriptor.
static xml::Element entity_extensions_element(const SamlForm &form) {
    xml::Element extensions = {.name = xml::MD.Extensions};
    const std::optional<Registration> &registration_member = registration_of(form);
    if (registration_member.has_value()) {
        const Registration &registration = registration_member.value();
        xml::Element element = {
            .name = xml::MDRPI.RegistrationInfo,
            .attributes =
                {
                    {{"registrationAuthority"}, registration.authority},
                    {{"registrationInstant"}, registration.instant},
                },
        };
        for (const LocalizedUrl &policy :
             registration.policies.value_or(std::vector<LocalizedUrl>{})) {
            element.children.push_back(
                localized_url_element(xml::MDRPI.RegistrationPolicy, policy));
        }
        extensions.children.push_back(element);
    }
    std::optional<SpType> sp_type = sp_type_of(form);
    if (sp_type.has_value()) {
        extensions.children.push_back({
            .name = xml::EIDAS.SPType,
            .text = std::string(sp_type_text(sp_type.value())),
        });
    }
    const std::optional<std::vector<DescriptorAttribute>> &entity_attributes =
        entity_attributes_of(form);
    if (entity_attributes.has_value()) {
        xml::Element attributes = {.name = xml::MDATTR.EntityAttributes};
        for (const DescriptorAttribute &attribute : entity_attributes.value()) {
            attributes.children.push_back(attribute_element(
                attribute.name, attribute.name_format, attribute.friendly_name, attribute.values));
        }
        extensions.children.push_back(attributes);
    }
    const std::optional<AlgorithmSupport> &algorithm_support = algorithm_support_of(form);
    if (algorithm_support.has_value()) {
        const AlgorithmSupport &support = algorithm_support.value();
        for (DigestMethod method : support.digest_methods.value_or(std::vector<DigestMethod>{})) {
            extensions.children.push_back({
                .name = xml::ALG.DigestMethod,
                .attributes = {{{"Algorithm"}, std::string(digest_method_uri(method))}},
            });
        }
        for (const SigningMethodSupport &method :
             support.signing_methods.value_or(std::vector<SigningMethodSupport>{})) {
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
    add_extensions(extensions, entity_extensions_of(form));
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
    for (const std::string &address :
         contact.email_addresses.value_or(std::vector<std::string>{})) {
        element.children.push_back({.name = xml::MD.EmailAddress, .text = address});
    }
    for (const std::string &number :
         contact.telephone_numbers.value_or(std::vector<std::string>{})) {
        element.children.push_back({.name = xml::MD.TelephoneNumber, .text = number});
    }
    return element;
}

xml::Doc write_descriptor(const SamlDescriptor &descriptor, const DescriptorIssuance &issuance) {
    const SamlForm &form = descriptor.form;
    xml::Element root = {
        .name = xml::MD.EntityDescriptor,
        .attributes =
            {
                {{"entityID"}, entity_id_of(form)},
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
    xml::Element extensions = entity_extensions_element(form);
    if (has_content(extensions)) {
        root.children.push_back(extensions);
    }
    root.children.push_back(role_element(form));
    const std::optional<Organization> &organization_member = organization_of(form);
    if (organization_member.has_value()) {
        const Organization &organization = organization_member.value();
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
    for (const Contact &contact : contacts_of(form).value_or(std::vector<Contact>{})) {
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
        read = read_descriptor(xml::root_of(document.get()), conforms_to_of(resolved.form));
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
