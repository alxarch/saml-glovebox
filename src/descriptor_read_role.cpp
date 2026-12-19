// The strict reader of the role descriptor: md:SPSSODescriptor or md:IDPSSODescriptor,
// with its keys and its endpoints.
#include "descriptor_read_parts.hpp"

#include "base64.hpp"
#include "descriptor.hpp"
#include "refusal.hpp"
#include "text.hpp"

static const char SAML_PROTOCOL[] = "urn:oasis:names:tc:SAML:2.0:protocol";
static const char RSA_OAEP_MGF1P[] = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
static const char RSA_OAEP[] = "http://www.w3.org/2009/xmlenc11#rsa-oaep";

// The value of a type that XML Schema collapses, with no check: for .transform().
static std::string collapsed_text_of(const std::string &text) {
    return std::string(trim(text));
}

// The default index of an indexed list (SAML Metadata 2.2.3): the first item with
// isDefault true; else the first one with no isDefault; else the first one. Two items with
// isDefault true are refused (descriptor-XML-09), with the position of `element`.
static int64_t default_index(xml::Node element, const std::vector<int64_t> &indexes,
                             const std::vector<std::optional<bool>> &defaults,
                             const xml::Name &item) {
    std::optional<int64_t> marked_true;
    std::optional<int64_t> no_attribute;
    for (size_t i = 0; i < indexes.size(); i++) {
        if (defaults[i] == true) {
            if (marked_true.has_value()) {
                throw xml_error(element, "09",
                                "two items of " + xml::clark_name(item) + " have isDefault true");
            }
            marked_true = indexes[i];
        }
        if (!defaults[i].has_value() && !no_attribute.has_value()) {
            no_attribute = indexes[i];
        }
    }
    if (marked_true.has_value()) {
        return marked_true.value();
    }
    if (no_attribute.has_value()) {
        return no_attribute.value();
    }
    return indexes[0];
}

// The binding of an endpoint of SAML: post or redirect (descriptor-XML-04).
static Binding read_binding(Marked &marked) {
    std::string uri = take_collapsed(marked, {"Binding"});
    std::optional<Binding> binding = binding_from_uri(uri);
    if (!binding.has_value()) {
        throw xml_error(marked.element, "04",
                        "the element " + marked.where + " has the binding " + uri +
                            ", which the descriptor does not have");
    }
    return binding.value();
}

// ---- Keys ----

// The certificate of an md:KeyDescriptor: ds:KeyInfo with exactly one ds:X509Data with
// exactly one ds:X509Certificate (descriptor-XML-05).
static std::string read_key_info(xml::Node key_info) {
    Marked info = marked_parts(key_info);
    if (!info.parts.attributes.empty() || info.parts.elements.size() != 1 ||
        info.parts.elements[0].name() != xml::DSIG.X509Data) {
        throw xml_error(info.element, "05", "a ds:KeyInfo is not exactly one ds:X509Data");
    }
    expect_no_text(info);
    Marked data = marked_parts(info.parts.elements[0]);
    if (!data.parts.attributes.empty() || data.parts.elements.size() != 1 ||
        data.parts.elements[0].name() != xml::DSIG.X509Certificate) {
        throw xml_error(data.element, "05", "a ds:X509Data is not exactly one ds:X509Certificate");
    }
    expect_no_text(data);
    Marked certificate = marked_parts(data.parts.elements[0]);
    if (!certificate.parts.attributes.empty()) {
        throw xml_error(certificate.element, "05", "a ds:X509Certificate has an attribute");
    }
    std::string base64;
    for (char character : only_text(certificate)) {
        if (!is_white_space(character)) {
            base64 += character;
        }
    }
    std::optional<std::string> der = decode_base64(base64);
    if (!der.has_value()) {
        throw xml_error(certificate.element, "05", "a ds:X509Certificate is not base64 text");
    }
    try {
        certificate_from_der(der.value());
    } catch (const Refusal &) {
        throw xml_error(certificate.element, "05",
                        "a ds:X509Certificate is not one X.509 certificate");
    }
    return base64;
}

// The algorithm of an md:EncryptionMethod. A method for the data goes to `content`, a
// method for the key to `transport`. xmlenc11#rsa-oaep must name SHA-256 and MGF1 with
// SHA-256: that is rsa-oaep-sha256.
static void read_encryption_method(xml::Node element, std::vector<EncryptionMethod> &content,
                                   std::vector<KeyTransportAlgorithm> &transport) {
    Marked marked = marked_parts(element);
    std::string algorithm = take_collapsed(marked, {"Algorithm"});
    expect_all_taken(marked);
    expect_no_text(marked);
    std::optional<EncryptionMethod> data = encryption_method_from_uri(algorithm);
    if (data.has_value() && marked.parts.elements.empty()) {
        content.push_back(data.value());
        return;
    }
    if (algorithm == RSA_OAEP_MGF1P && marked.parts.elements.empty()) {
        transport.push_back(KeyTransportAlgorithm::RSA_OAEP_MGF1P);
        return;
    }
    if (algorithm == RSA_OAEP && marked.parts.elements.size() == 2) {
        Marked digest = marked_parts(marked.parts.elements[0]);
        Marked mgf = marked_parts(marked.parts.elements[1]);
        bool sha256 = digest.element.name() == xml::DSIG.DigestMethod &&
                      take(digest, {"Algorithm"}).transform(collapsed_text_of) ==
                          std::string(digest_method_uri(DigestMethod::SHA256)) &&
                      mgf.element.name() == xml::XENC11.MGF &&
                      take(mgf, {"Algorithm"}).transform(collapsed_text_of) ==
                          std::string(mgf_method_uri(MGFMethod::SHA256));
        if (sha256) {
            expect_all_taken(digest);
            expect_all_taken(mgf);
            expect_no_text(digest);
            expect_no_text(mgf);
            if (digest.parts.elements.empty() && mgf.parts.elements.empty()) {
                transport.push_back(KeyTransportAlgorithm::RSA_OAEP_SHA256);
                return;
            }
        }
    }
    throw xml_error(marked.element, "01",
                    "an md:EncryptionMethod has an algorithm or a form that the "
                    "descriptor does not have");
}

static DescriptorKey read_key_descriptor(xml::Node element) {
    Marked marked = marked_parts(element);
    std::optional<std::string> use = take(marked, {"use"}).transform(collapsed_text_of);
    expect_all_taken(marked);
    expect_no_text(marked);
    Children children = {.elements = marked.parts.elements};
    if (!next_is(children, xml::DSIG.KeyInfo)) {
        throw xml_error(marked.element, "05", "an md:KeyDescriptor has no ds:KeyInfo");
    }
    CertificateInline certificate = {.der_base64 = {.text = read_key_info(take_child(children))}};
    std::vector<EncryptionMethod> content;
    std::vector<KeyTransportAlgorithm> transport;
    while (next_is(children, xml::MD.EncryptionMethod)) {
        read_encryption_method(take_child(children), content, transport);
    }
    expect_all_children_taken(children, marked);
    if (use == "signing") {
        if (!content.empty() || !transport.empty()) {
            throw xml_error(marked.element, "01",
                            "a signing md:KeyDescriptor has md:EncryptionMethod");
        }
        return SigningKey{.certificate = certificate};
    }
    std::optional<ContentEncryptionMethods> content_methods;
    if (!content.empty()) {
        content_methods = ContentEncryptionMethods{.items = content};
    }
    std::optional<KeyTransportMethods> transport_methods;
    if (!transport.empty()) {
        transport_methods = KeyTransportMethods{.items = transport};
    }
    if (use == "encryption") {
        return EncryptionKey{
            .certificate = certificate,
            .content_encryption_methods = content_methods,
            .key_transport_methods = transport_methods,
        };
    }
    if (use.has_value()) {
        throw xml_error(marked.element, "01",
                        "an md:KeyDescriptor has a use that is not signing or encryption");
    }
    return SigningAndEncryptionKey{
        .certificate = certificate,
        .content_encryption_methods = content_methods,
        .key_transport_methods = transport_methods,
    };
}

// ---- The role descriptor ----

static SingleLogoutService read_single_logout_service(xml::Node element) {
    Marked marked = marked_parts(element);
    SingleLogoutService service = {
        .binding = read_binding(marked),
        .location = {.text = take_collapsed(marked, {"Location"})},
    };
    std::optional<std::string> response_location =
        take_optional_collapsed(marked, {"ResponseLocation"});
    if (response_location.has_value()) {
        service.response_location = HttpUrl{.text = response_location.value()};
    }
    expect_all_taken(marked);
    expect_no_text(marked);
    if (!marked.parts.elements.empty()) {
        throw xml_error(marked.element, "01", "an md:SingleLogoutService has a child element");
    }
    return service;
}

static AttributeConsumingService read_attribute_consuming_service(xml::Node element,
                                                                  std::optional<bool> &is_default) {
    Marked marked = marked_parts(element);
    AttributeConsumingService service = {
        .index = {.number = take_number(marked, {"index"})},
    };
    is_default = take_optional_boolean(marked, {"isDefault"});
    expect_all_taken(marked);
    expect_no_text(marked);
    Children children = {.elements = marked.parts.elements};
    while (next_is(children, xml::MD.ServiceName)) {
        service.names.items.push_back(localized_text(take_child(children)));
    }
    std::vector<LocalizedText> descriptions;
    while (next_is(children, xml::MD.ServiceDescription)) {
        descriptions.push_back(localized_text(take_child(children)));
    }
    if (!descriptions.empty()) {
        service.descriptions = LocalizedTexts{.items = descriptions};
    }
    while (next_is(children, xml::MD.RequestedAttribute)) {
        service.requested_attributes.items.push_back(
            read_requested_attribute(take_child(children)));
    }
    expect_all_children_taken(children, marked);
    return service;
}

// The md:AssertionConsumerService elements of a service provider (descriptor-XML-16 if
// there is none).
static AssertionConsumerServices read_assertion_consumer_services(Children &children,
                                                                  const Marked &marked) {
    AssertionConsumerServices services;
    std::vector<int64_t> indexes;
    std::vector<std::optional<bool>> defaults;
    while (next_is(children, xml::MD.AssertionConsumerService)) {
        Marked endpoint = marked_parts(take_child(children));
        if (read_binding(endpoint) != Binding::POST) {
            throw xml_error(endpoint.element, "04",
                            "an md:AssertionConsumerService has a binding that is "
                            "not HTTP-POST");
        }
        AssertionConsumerService service = {
            .index = {.number = take_number(endpoint, {"index"})},
            .binding = AssertionConsumerBinding::POST,
            .location = {.text = take_collapsed(endpoint, {"Location"})},
        };
        indexes.push_back(service.index.number);
        defaults.push_back(take_optional_boolean(endpoint, {"isDefault"}));
        expect_all_taken(endpoint);
        expect_no_text(endpoint);
        if (!endpoint.parts.elements.empty()) {
            throw xml_error(endpoint.element, "01",
                            "an md:AssertionConsumerService has a child element");
        }
        services.endpoints.items.push_back(service);
    }
    if (indexes.empty()) {
        expect_all_children_taken(children, marked);
        throw xml_error(marked.element, "16",
                        "the md:SPSSODescriptor has no md:AssertionConsumerService");
    }
    services.default_index = {.number = default_index(marked.element, indexes, defaults,
                                                      xml::MD.AssertionConsumerService)};
    return services;
}

// The members of a service provider after the common children of md:SPSSODescriptor.
static SpDescriptor read_sp_role(Children &children, const Marked &marked,
                                 const RoleExtensions &extensions) {
    SpDescriptor sp;
    sp.assertion_consumer_services = read_assertion_consumer_services(children, marked);
    std::vector<int64_t> service_indexes;
    std::vector<std::optional<bool>> service_defaults;
    AttributeConsumingServices consuming;
    while (next_is(children, xml::MD.AttributeConsumingService)) {
        std::optional<bool> is_default;
        AttributeConsumingService service =
            read_attribute_consuming_service(take_child(children), is_default);
        service_indexes.push_back(service.index.number);
        service_defaults.push_back(is_default);
        consuming.services.items.push_back(service);
    }
    if (!consuming.services.items.empty()) {
        consuming.default_index = {.number = default_index(marked.element, service_indexes,
                                                           service_defaults,
                                                           xml::MD.AttributeConsumingService)};
        sp.attribute_consuming_services = consuming;
    }
    if (!extensions.discovery_responses.empty()) {
        sp.discovery_responses = DiscoveryResponses{
            .default_index = {.number = default_index(marked.element, extensions.discovery_indexes,
                                                      extensions.discovery_defaults,
                                                      xml::IDPDISC.DiscoveryResponse)},
            .endpoints = {.items = extensions.discovery_responses},
        };
    }
    if (extensions.node_country.has_value()) {
        sp.eidas = SpEidas{.node_country = NodeCountry{.text = extensions.node_country.value()}};
    }
    expect_all_children_taken(children, marked);
    return sp;
}

// The members of an identity provider after the common children of md:IDPSSODescriptor.
static IdpDescriptor read_idp_role(Children &children, const Marked &marked,
                                   const RoleExtensions &extensions) {
    IdpDescriptor idp;
    while (next_is(children, xml::MD.SingleSignOnService)) {
        Marked endpoint = marked_parts(take_child(children));
        SingleSignOnService service = {
            .binding = read_binding(endpoint),
            .location = {.text = take_collapsed(endpoint, {"Location"})},
        };
        expect_all_taken(endpoint);
        expect_no_text(endpoint);
        if (!endpoint.parts.elements.empty()) {
            throw xml_error(endpoint.element, "01",
                            "an md:SingleSignOnService has a child element");
        }
        idp.single_sign_on_services.items.push_back(service);
    }
    std::vector<AttributeDeclaration> attributes;
    while (next_is(children, xml::SAML.Attribute)) {
        attributes.push_back(read_attribute_declaration(take_child(children)));
    }
    if (!attributes.empty()) {
        idp.attributes = AttributeDeclarations{.items = attributes};
    }
    expect_all_children_taken(children, marked);
    idp.disco_hints = extensions.disco_hints;
    if (!extensions.scopes.empty()) {
        idp.scopes = Scopes{.items = extensions.scopes};
    }
    if (extensions.node_country.has_value()) {
        idp.eidas = IdpEidas{.node_country = {.text = extensions.node_country.value()}};
    }
    return idp;
}

SamlForm read_role(xml::Node element, CommonParts &common) {
    Marked marked = marked_parts(element);
    Role role = Role::IDP;
    if (element.name() == xml::MD.SPSSODescriptor) {
        role = Role::SP;
    }
    std::vector<std::string> protocols =
        split_words(take_necessary(marked, {"protocolSupportEnumeration"}));
    if (protocols != std::vector<std::string>{SAML_PROTOCOL}) {
        throw xml_error(marked.element, "03",
                        "the role descriptor names a protocol other than SAML 2.0");
    }
    // The flags of the role.
    std::optional<bool> authn_requests_signed;
    std::optional<bool> want_assertions_signed;
    std::optional<bool> want_authn_requests_signed;
    switch (role) {
    case Role::SP:
        authn_requests_signed = take_optional_boolean(marked, {"AuthnRequestsSigned"});
        want_assertions_signed = take_optional_boolean(marked, {"WantAssertionsSigned"});
        break;
    case Role::IDP:
        want_authn_requests_signed = take_optional_boolean(marked, {"WantAuthnRequestsSigned"});
        break;
    }
    expect_all_taken(marked);
    expect_no_text(marked);

    Children children = {.elements = marked.parts.elements};
    RoleExtensions extensions;
    if (next_is(children, xml::MD.Extensions)) {
        extensions = read_role_extensions(take_child(children), role);
    }
    while (next_is(children, xml::MD.KeyDescriptor)) {
        common.keys.push_back(read_key_descriptor(take_child(children)));
    }
    while (next_is(children, xml::MD.SingleLogoutService)) {
        common.single_logout_services.push_back(read_single_logout_service(take_child(children)));
    }
    while (next_is(children, xml::MD.NameIDFormat)) {
        common.name_id_formats.push_back({.text = collapsed_element_text(take_child(children))});
    }
    common.ui_info = extensions.ui_info;
    common.role_extensions = extensions.elements;

    switch (role) {
    case Role::SP: {
        SpDescriptor sp = read_sp_role(children, marked, extensions);
        sp.authn_requests_signed = authn_requests_signed.value_or(false);
        sp.want_assertions_signed = want_assertions_signed.value_or(false);
        return sp;
    }
    case Role::IDP: {
        IdpDescriptor idp = read_idp_role(children, marked, extensions);
        idp.want_authn_requests_signed = want_authn_requests_signed.value_or(false);
        return idp;
    }
    }
}
