// The writer of the role descriptor: md:SPSSODescriptor or md:IDPSSODescriptor, with its
// keys, its endpoints and its md:Extensions.
#include "descriptor_xml_parts.hpp"

#include "base64.hpp"
#include "descriptor.hpp"
#include "refusal.hpp"

// The value of protocolSupportEnumeration: SAML 2.0.
static const char SAML_PROTOCOL[] = "urn:oasis:names:tc:SAML:2.0:protocol";

// The binding of idpdisc:DiscoveryResponse.
static const char DISCOVERY_BINDING[] =
    "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol";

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
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::DESCRIPTOR,
            .message = "the descriptor has a certificate that is not resolved",
        };
    case CertificateInline::source:
        return std::get<CertificateInline>(certificate).der_base64.text;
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
static std::string keywords_text(const KeywordTexts &words) {
    std::string text;
    for (const Keyword &word : words.items) {
        if (!text.empty()) {
            text += ' ';
        }
        for (char character : word.text) {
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
    for (const LocalizedText &text : info.display_names.value_or(LocalizedTexts{}).items) {
        element.children.push_back(localized_text_element(xml::MDUI.DisplayName, text));
    }
    for (const LocalizedText &text : info.descriptions.value_or(LocalizedTexts{}).items) {
        element.children.push_back(localized_text_element(xml::MDUI.Description, text));
    }
    for (const Keywords &keywords : info.keywords.value_or(KeywordLists{}).items) {
        element.children.push_back({
            .name = xml::MDUI.Keywords,
            .attributes = {{xml::XML.lang, keywords.lang.text}},
            .text = keywords_text(keywords.words),
        });
    }
    for (const Logo &logo : info.logos.value_or(Logos{}).items) {
        element.children.push_back({
            .name = xml::MDUI.Logo,
            .attributes =
                {
                    {{"height"}, number_text(logo.height_pixels.number)},
                    {{"width"}, number_text(logo.width_pixels.number)},
                    {xml::XML.lang, optional_text(logo.lang)},
                },
            .text = logo.url.text,
        });
    }
    for (const LocalizedUrl &url : info.information_urls.value_or(LocalizedUrls{}).items) {
        element.children.push_back(localized_url_element(xml::MDUI.InformationURL, url));
    }
    for (const LocalizedUrl &url : info.privacy_statement_urls.value_or(LocalizedUrls{}).items) {
        element.children.push_back(localized_url_element(xml::MDUI.PrivacyStatementURL, url));
    }
    return element;
}

static xml::Element disco_hints_element(const DiscoHints &hints) {
    xml::Element element = {.name = xml::MDUI.DiscoHints};
    for (const IpHint &hint : hints.ip_hints.value_or(IpHints{}).items) {
        element.children.push_back({.name = xml::MDUI.IPHint, .text = hint.text});
    }
    for (const DomainHint &hint : hints.domain_hints.value_or(DomainHints{}).items) {
        element.children.push_back({.name = xml::MDUI.DomainHint, .text = hint.text});
    }
    for (const GeolocationHint &hint : hints.geolocation_hints.value_or(GeolocationHints{}).items) {
        element.children.push_back({.name = xml::MDUI.GeolocationHint, .text = hint.text});
    }
    return element;
}

static xml::Element scope_element(const Scope &scope) {
    switch (match_of(scope)) {
    case LiteralScope::match:
        return {
            .name = xml::SHIBMD.Scope,
            .attributes = {{{"regexp"}, "false"}},
            .text = std::get<LiteralScope>(scope).value.text,
        };
    case RegexpScope::match:
        return {
            .name = xml::SHIBMD.Scope,
            .attributes = {{{"regexp"}, "true"}},
            .text = std::get<RegexpScope>(scope).pattern.text,
        };
    }
}

// The children of md:Extensions of the role descriptor of a service provider, after
// mdui:UIInfo.
static void add_sp_role_extensions(xml::Element &extensions, const SpDescriptor &sp) {
    if (sp.discovery_responses.has_value()) {
        const DiscoveryResponses &responses = sp.discovery_responses.value();
        for (const DiscoveryResponse &endpoint : responses.endpoints.items) {
            extensions.children.push_back({
                .name = xml::IDPDISC.DiscoveryResponse,
                .attributes =
                    {
                        {{"Binding"}, DISCOVERY_BINDING},
                        {{"Location"}, endpoint.location.text},
                        {{"index"}, number_text(endpoint.index.number)},
                        {{"isDefault"},
                         default_attribute(endpoint.index.number, responses.default_index.number)},
                    },
            });
        }
    }
    if (sp.eidas.has_value() && sp.eidas.value().node_country.has_value()) {
        extensions.children.push_back(
            {.name = xml::EIDAS.NodeCountry, .text = sp.eidas.value().node_country.value().text});
    }
}

// The children of md:Extensions of the role descriptor of an identity provider, after
// mdui:UIInfo.
static void add_idp_role_extensions(xml::Element &extensions, const IdpDescriptor &idp) {
    if (idp.disco_hints.has_value()) {
        extensions.children.push_back(disco_hints_element(idp.disco_hints.value()));
    }
    for (const Scope &scope : idp.scopes.value_or(Scopes{}).items) {
        extensions.children.push_back(scope_element(scope));
    }
    if (idp.eidas.has_value()) {
        extensions.children.push_back(
            {.name = xml::EIDAS.NodeCountry, .text = idp.eidas.value().node_country.text});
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
                {{"Location"}, service.location.text},
                {{"ResponseLocation"}, optional_text(service.response_location)},
            },
    };
}

static xml::Element attribute_consuming_service_element(const AttributeConsumingService &service,
                                                        int64_t default_index) {
    xml::Element element = {
        .name = xml::MD.AttributeConsumingService,
        .attributes =
            {
                {{"index"}, number_text(service.index.number)},
                {{"isDefault"}, default_attribute(service.index.number, default_index)},
            },
    };
    for (const LocalizedText &text : service.names.items) {
        element.children.push_back(localized_text_element(xml::MD.ServiceName, text));
    }
    for (const LocalizedText &text : service.descriptions.value_or(LocalizedTexts{}).items) {
        element.children.push_back(localized_text_element(xml::MD.ServiceDescription, text));
    }
    for (const RequestedAttribute &attribute : service.requested_attributes.items) {
        xml::Element requested = {
            .name = xml::MD.RequestedAttribute,
            .attributes =
                {
                    {{"Name"}, attribute.name.text},
                    {{"NameFormat"}, optional_text(attribute.name_format)},
                    {{"FriendlyName"}, optional_text(attribute.friendly_name)},
                    {{"isRequired"}, bool_text(attribute.is_required)},
                },
        };
        for (const DescriptorAttributeValue &value :
             attribute.values.value_or(AttributeValues{}).items) {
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
         single_logout_services_of(form).value_or(SingleLogoutServices{}).items) {
        role.children.push_back(single_logout_element(service));
    }
    for (const Uri &format : name_id_formats_of(form).value_or(NameIdFormats{}).items) {
        role.children.push_back({.name = xml::MD.NameIDFormat, .text = format.text});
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
    for (const AssertionConsumerService &endpoint : services.endpoints.items) {
        role.children.push_back({
            .name = xml::MD.AssertionConsumerService,
            .attributes =
                {
                    {{"Binding"}, std::string(binding_uri(Binding::POST))},
                    {{"Location"}, endpoint.location.text},
                    {{"index"}, number_text(endpoint.index.number)},
                    {{"isDefault"},
                     default_attribute(endpoint.index.number, services.default_index.number)},
                },
        });
    }
    if (sp.attribute_consuming_services.has_value()) {
        const AttributeConsumingServices &consuming = sp.attribute_consuming_services.value();
        for (const AttributeConsumingService &service : consuming.services.items) {
            role.children.push_back(
                attribute_consuming_service_element(service, consuming.default_index.number));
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
    for (const SingleSignOnService &service : idp.single_sign_on_services.items) {
        role.children.push_back({
            .name = xml::MD.SingleSignOnService,
            .attributes =
                {
                    {{"Binding"}, std::string(binding_uri(service.binding))},
                    {{"Location"}, service.location.text},
                },
        });
    }
    for (const AttributeDeclaration &attribute :
         idp.attributes.value_or(AttributeDeclarations{}).items) {
        role.children.push_back(
            attribute_element(attribute.name, attribute.name_format, attribute.friendly_name,
                              attribute.values.value_or(AttributeValues{}).items));
    }
    return role;
}

xml::Element role_element(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return sp_role_element(form, std::get<SpDescriptor>(form));
    case IdpDescriptor::role:
        return idp_role_element(form, std::get<IdpDescriptor>(form));
    }
}
