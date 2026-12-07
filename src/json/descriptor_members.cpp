#include "descriptor_members.hpp"

#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace json {

static const char NS_XML_SCHEMA[] = "http://www.w3.org/2001/XMLSchema";

static void put_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                     const std::string &text) {
    yyjson_mut_obj_add_strncpy(doc, object, name, text.data(), text.size());
}

static void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                              const std::optional<std::string> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value());
    }
}

static void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                              const std::optional<Text> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value().text);
    }
}

static void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                              const std::optional<UtcTime> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value().text);
    }
}

static void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                              const std::optional<Lang> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value().text);
    }
}

static void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                              const std::optional<Uri> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value().text);
    }
}

static void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                              const std::optional<HttpUrl> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value().text);
    }
}

static void put_word(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                     std::string_view word) {
    yyjson_mut_obj_add_strncpy(doc, object, name, word.data(), word.size());
}

static void append_text(yyjson_mut_doc *doc, yyjson_mut_val *array, std::string_view text) {
    yyjson_mut_arr_add_strncpy(doc, array, text.data(), text.size());
}

// A member that is a list of texts. A list with no item is not written.
static void put_texts(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                      const std::vector<std::string> &texts) {
    if (texts.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, name);
    for (const std::string &text : texts) {
        append_text(doc, array, text);
    }
}

static void put_localized_texts(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                                const LocalizedTexts &texts) {
    if (texts.items.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, name);
    for (const LocalizedText &text : texts.items) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, item, "lang", text.lang.text);
        put_text(doc, item, "text", text.text.text);
    }
}

static void put_localized_urls(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                               const LocalizedUrls &urls) {
    if (urls.items.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, name);
    for (const LocalizedUrl &url : urls.items) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, item, "lang", url.lang.text);
        put_text(doc, item, "url", url.url.text);
    }
}

static void put_attribute_values(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                 const std::vector<DescriptorAttributeValue> &values) {
    if (values.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "values");
    for (const DescriptorAttributeValue &value : values) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        switch (type_of(value)) {
        case TextValue::type:
            put_word(doc, item, "type", "text");
            put_text(doc, item, "text", std::get<TextValue>(value).text);
            break;
        case TypedTextValue::type: {
            const TypedTextValue &typed = std::get<TypedTextValue>(value);
            put_word(doc, item, "type", "typed_text");
            yyjson_mut_val *type = yyjson_mut_obj_add_obj(doc, item, "xsi_type");
            put_word(doc, type, "namespace", NS_XML_SCHEMA);
            put_word(doc, type, "name", xsi_type_name(typed.xsi_type.name));
            put_text(doc, item, "text", typed.text);
            break;
        }
        }
    }
}

// entity_attributes. A list with no item is not written.
static void put_entity_attributes(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                  const std::vector<DescriptorAttribute> &attributes) {
    if (attributes.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "entity_attributes");
    for (const DescriptorAttribute &attribute : attributes) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, item, "name", attribute.name.text);
        put_optional_text(doc, item, "name_format", attribute.name_format);
        put_optional_text(doc, item, "friendly_name", attribute.friendly_name);
        put_attribute_values(doc, item, attribute.values);
    }
}

// `attributes` of an identity provider. A list with no item is not written.
static void put_attribute_declarations(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                       const std::vector<AttributeDeclaration> &attributes) {
    if (attributes.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "attributes");
    for (const AttributeDeclaration &attribute : attributes) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, item, "name", attribute.name.text);
        put_optional_text(doc, item, "name_format", attribute.name_format);
        put_optional_text(doc, item, "friendly_name", attribute.friendly_name);
        put_attribute_values(doc, item,
                             attribute.values.value_or(std::vector<DescriptorAttributeValue>{}));
    }
}

static void put_single_logout_services(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                       const SingleLogoutServices &services) {
    if (services.items.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "single_logout_services");
    for (const SingleLogoutService &service : services.items) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_word(doc, item, "binding", binding_text(service.binding));
        put_text(doc, item, "location", service.location.text);
        put_optional_text(doc, item, "response_location", service.response_location);
    }
}

static yyjson_mut_val *encode_ui_info(yyjson_mut_doc *doc, const UiInfo &info) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_localized_texts(doc, object, "display_names",
                        info.display_names.value_or(LocalizedTexts{}));
    put_localized_texts(doc, object, "descriptions", info.descriptions.value_or(LocalizedTexts{}));
    if (info.keywords.has_value()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "keywords");
        for (const Keywords &keywords : info.keywords.value().items) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            put_text(doc, item, "lang", keywords.lang.text);
            std::vector<std::string> words;
            for (const Keyword &word : keywords.words.items) {
                words.push_back(word.text);
            }
            put_texts(doc, item, "words", words);
        }
    }
    put_localized_urls(doc, object, "information_urls",
                       info.information_urls.value_or(LocalizedUrls{}));
    put_localized_urls(doc, object, "privacy_statement_urls",
                       info.privacy_statement_urls.value_or(LocalizedUrls{}));
    if (info.logos.has_value()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "logos");
        for (const Logo &logo : info.logos.value().items) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            put_text(doc, item, "url", logo.url.text);
            yyjson_mut_obj_add_int(doc, item, "width_pixels", logo.width_pixels.number);
            yyjson_mut_obj_add_int(doc, item, "height_pixels", logo.height_pixels.number);
            put_optional_text(doc, item, "lang", logo.lang);
        }
    }
    return object;
}

// ---- Extension elements: one function for each level ----

// A new item of `array` with the members of an extension element that each level has:
// `content`, `namespace`, `name` and `attributes`.
static yyjson_mut_val *add_extension_item(yyjson_mut_doc *doc, yyjson_mut_val *array,
                                          std::string_view content,
                                          const std::string &namespace_uri, const std::string &name,
                                          const std::optional<ExtensionAttributes> &attributes) {
    yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
    put_word(doc, item, "content", content);
    put_text(doc, item, "namespace", namespace_uri);
    put_text(doc, item, "name", name);
    if (attributes.has_value()) {
        yyjson_mut_val *object = yyjson_mut_obj_add_obj(doc, item, "attributes");
        for (const std::pair<const std::string, std::string> &attribute : attributes.value()) {
            yyjson_mut_obj_add(
                object, yyjson_mut_strncpy(doc, attribute.first.data(), attribute.first.size()),
                yyjson_mut_strncpy(doc, attribute.second.data(), attribute.second.size()));
        }
    }
    return item;
}

static yyjson_mut_val *encode_extensions_4(yyjson_mut_doc *doc,
                                           const std::vector<ExtensionElement4> &elements) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const ExtensionElement4 &element : elements) {
        switch (content_of_4(element)) {
        case ExtensionLeafEmpty::content: {
            const ExtensionLeafEmpty &empty = std::get<ExtensionLeafEmpty>(element);
            add_extension_item(doc, array, "empty", empty.namespace_uri, empty.name,
                               empty.attributes);
            break;
        }
        case ExtensionLeafText::content: {
            const ExtensionLeafText &text = std::get<ExtensionLeafText>(element);
            yyjson_mut_val *item = add_extension_item(doc, array, "text", text.namespace_uri,
                                                      text.name, text.attributes);
            put_text(doc, item, "text", text.text);
            break;
        }
        }
    }
    return array;
}

static yyjson_mut_val *encode_extensions_3(yyjson_mut_doc *doc,
                                           const std::vector<ExtensionElement3> &elements) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const ExtensionElement3 &element : elements) {
        switch (content_of_3(element)) {
        case ExtensionEmpty::content: {
            const ExtensionEmpty &empty = std::get<ExtensionEmpty>(element);
            add_extension_item(doc, array, "empty", empty.namespace_uri, empty.name,
                               empty.attributes);
            break;
        }
        case ExtensionText::content: {
            const ExtensionText &text = std::get<ExtensionText>(element);
            yyjson_mut_val *item = add_extension_item(doc, array, "text", text.namespace_uri,
                                                      text.name, text.attributes);
            put_text(doc, item, "text", text.text);
            break;
        }
        case ExtensionElements3::content: {
            const ExtensionElements3 &parent = std::get<ExtensionElements3>(element);
            yyjson_mut_val *item = add_extension_item(doc, array, "elements", parent.namespace_uri,
                                                      parent.name, parent.attributes);
            yyjson_mut_obj_add_val(doc, item, "elements",
                                   encode_extensions_4(doc, parent.elements));
            break;
        }
        }
    }
    return array;
}

static yyjson_mut_val *encode_extensions_2(yyjson_mut_doc *doc,
                                           const std::vector<ExtensionElement2> &elements) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const ExtensionElement2 &element : elements) {
        switch (content_of_2(element)) {
        case ExtensionEmpty::content: {
            const ExtensionEmpty &empty = std::get<ExtensionEmpty>(element);
            add_extension_item(doc, array, "empty", empty.namespace_uri, empty.name,
                               empty.attributes);
            break;
        }
        case ExtensionText::content: {
            const ExtensionText &text = std::get<ExtensionText>(element);
            yyjson_mut_val *item = add_extension_item(doc, array, "text", text.namespace_uri,
                                                      text.name, text.attributes);
            put_text(doc, item, "text", text.text);
            break;
        }
        case ExtensionElements2::content: {
            const ExtensionElements2 &parent = std::get<ExtensionElements2>(element);
            yyjson_mut_val *item = add_extension_item(doc, array, "elements", parent.namespace_uri,
                                                      parent.name, parent.attributes);
            yyjson_mut_obj_add_val(doc, item, "elements",
                                   encode_extensions_3(doc, parent.elements));
            break;
        }
        }
    }
    return array;
}

static yyjson_mut_val *encode_extensions_1(yyjson_mut_doc *doc,
                                           const std::vector<ExtensionElement1> &elements) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const ExtensionElement1 &element : elements) {
        switch (content_of_1(element)) {
        case ExtensionEmpty::content: {
            const ExtensionEmpty &empty = std::get<ExtensionEmpty>(element);
            add_extension_item(doc, array, "empty", empty.namespace_uri, empty.name,
                               empty.attributes);
            break;
        }
        case ExtensionText::content: {
            const ExtensionText &text = std::get<ExtensionText>(element);
            yyjson_mut_val *item = add_extension_item(doc, array, "text", text.namespace_uri,
                                                      text.name, text.attributes);
            put_text(doc, item, "text", text.text);
            break;
        }
        case ExtensionElements1::content: {
            const ExtensionElements1 &parent = std::get<ExtensionElements1>(element);
            yyjson_mut_val *item = add_extension_item(doc, array, "elements", parent.namespace_uri,
                                                      parent.name, parent.attributes);
            yyjson_mut_obj_add_val(doc, item, "elements",
                                   encode_extensions_2(doc, parent.elements));
            break;
        }
        }
    }
    return array;
}

// ---- The roles ----

// The flags and the endpoints of a service provider. An endpoint list with no item is not
// written: a projection can have one.
static void put_sp_head(yyjson_mut_doc *doc, yyjson_mut_val *root, const SpDescriptor &sp) {
    yyjson_mut_obj_add_bool(doc, root, "authn_requests_signed", sp.authn_requests_signed);
    yyjson_mut_obj_add_bool(doc, root, "want_assertions_signed", sp.want_assertions_signed);
    if (sp.assertion_consumer_services.endpoints.items.empty()) {
        return;
    }
    yyjson_mut_val *services = yyjson_mut_obj_add_obj(doc, root, "assertion_consumer_services");
    yyjson_mut_obj_add_int(doc, services, "default_index",
                           sp.assertion_consumer_services.default_index.number);
    yyjson_mut_val *endpoints = yyjson_mut_obj_add_arr(doc, services, "endpoints");
    for (const AssertionConsumerService &endpoint :
         sp.assertion_consumer_services.endpoints.items) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, endpoints);
        yyjson_mut_obj_add_int(doc, item, "index", endpoint.index.number);
        put_word(doc, item, "binding", binding_text(Binding::POST));
        put_text(doc, item, "location", endpoint.location.text);
    }
}

// The flag and the endpoints of an identity provider, as for a service provider.
static void put_idp_head(yyjson_mut_doc *doc, yyjson_mut_val *root, const IdpDescriptor &idp) {
    yyjson_mut_obj_add_bool(doc, root, "want_authn_requests_signed",
                            idp.want_authn_requests_signed);
    if (idp.single_sign_on_services.items.empty()) {
        return;
    }
    yyjson_mut_val *services = yyjson_mut_obj_add_arr(doc, root, "single_sign_on_services");
    for (const SingleSignOnService &service : idp.single_sign_on_services.items) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, services);
        put_word(doc, item, "binding", binding_text(service.binding));
        put_text(doc, item, "location", service.location.text);
    }
}

static void put_sp_members(yyjson_mut_doc *doc, yyjson_mut_val *root, const SpDescriptor &sp) {
    if (sp.attribute_consuming_services.has_value()) {
        const AttributeConsumingServices &value = sp.attribute_consuming_services.value();
        yyjson_mut_val *services =
            yyjson_mut_obj_add_obj(doc, root, "attribute_consuming_services");
        yyjson_mut_obj_add_int(doc, services, "default_index", value.default_index.number);
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, services, "services");
        for (const AttributeConsumingService &service : value.services.items) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            yyjson_mut_obj_add_int(doc, item, "index", service.index.number);
            put_localized_texts(doc, item, "names", service.names);
            put_localized_texts(doc, item, "descriptions",
                                service.descriptions.value_or(LocalizedTexts{}));
            yyjson_mut_val *requested = yyjson_mut_obj_add_arr(doc, item, "requested_attributes");
            for (const RequestedAttribute &attribute : service.requested_attributes.items) {
                yyjson_mut_val *entry = yyjson_mut_arr_add_obj(doc, requested);
                put_text(doc, entry, "name", attribute.name.text);
                put_optional_text(doc, entry, "name_format", attribute.name_format);
                put_optional_text(doc, entry, "friendly_name", attribute.friendly_name);
                yyjson_mut_obj_add_bool(doc, entry, "is_required", attribute.is_required);
                put_attribute_values(
                    doc, entry, attribute.values.value_or(std::vector<DescriptorAttributeValue>{}));
            }
        }
    }
    if (sp.discovery_responses.has_value()) {
        const DiscoveryResponses &value = sp.discovery_responses.value();
        yyjson_mut_val *responses = yyjson_mut_obj_add_obj(doc, root, "discovery_responses");
        yyjson_mut_obj_add_int(doc, responses, "default_index", value.default_index.number);
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, responses, "endpoints");
        for (const DiscoveryResponse &endpoint : value.endpoints.items) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            yyjson_mut_obj_add_int(doc, item, "index", endpoint.index.number);
            put_text(doc, item, "location", endpoint.location.text);
        }
    }
    if (sp.eidas.has_value()) {
        yyjson_mut_val *eidas = yyjson_mut_obj_add_obj(doc, root, "eidas");
        put_optional_text(doc, eidas, "node_country", sp.eidas.value().node_country);
        if (sp.eidas.value().sp_type.has_value()) {
            put_word(doc, eidas, "sp_type", sp_type_text(sp.eidas.value().sp_type.value()));
        }
    }
}

static void put_scope(yyjson_mut_doc *doc, yyjson_mut_val *array, const Scope &scope) {
    yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
    switch (match_of(scope)) {
    case LiteralScope::match:
        put_word(doc, item, "match", "literal");
        put_text(doc, item, "value", std::get<LiteralScope>(scope).value.text);
        return;
    case RegexpScope::match:
        put_word(doc, item, "match", "regexp");
        put_text(doc, item, "pattern", std::get<RegexpScope>(scope).pattern.text);
        return;
    }
}

static void put_idp_members(yyjson_mut_doc *doc, yyjson_mut_val *root, const IdpDescriptor &idp) {
    put_attribute_declarations(doc, root,
                               idp.attributes.value_or(std::vector<AttributeDeclaration>{}));
    if (idp.scopes.has_value()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, root, "scopes");
        for (const Scope &scope : idp.scopes.value().items) {
            put_scope(doc, array, scope);
        }
    }
    if (idp.disco_hints.has_value()) {
        const DiscoHints &hints = idp.disco_hints.value();
        yyjson_mut_val *object = yyjson_mut_obj_add_obj(doc, root, "disco_hints");
        std::vector<std::string> ip_hints;
        for (const IpHint &hint : hints.ip_hints.value_or(IpHints{}).items) {
            ip_hints.push_back(hint.text);
        }
        put_texts(doc, object, "ip_hints", ip_hints);
        std::vector<std::string> domain_hints;
        for (const DomainHint &hint : hints.domain_hints.value_or(DomainHints{}).items) {
            domain_hints.push_back(hint.text);
        }
        put_texts(doc, object, "domain_hints", domain_hints);
        std::vector<std::string> geolocation_hints;
        for (const GeolocationHint &hint :
             hints.geolocation_hints.value_or(GeolocationHints{}).items) {
            geolocation_hints.push_back(hint.text);
        }
        put_texts(doc, object, "geolocation_hints", geolocation_hints);
    }
    if (idp.eidas.has_value()) {
        yyjson_mut_val *eidas = yyjson_mut_obj_add_obj(doc, root, "eidas");
        put_text(doc, eidas, "node_country", idp.eidas.value().node_country);
    }
}

static void put_contacts(yyjson_mut_doc *doc, yyjson_mut_val *root, const Contacts &contacts) {
    if (contacts.items.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, root, "contacts");
    for (const Contact &contact : contacts.items) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_word(doc, item, "type", contact_type_text(contact.type));
        put_optional_text(doc, item, "company", contact.company);
        put_optional_text(doc, item, "given_name", contact.given_name);
        put_optional_text(doc, item, "sur_name", contact.sur_name);
        if (contact.email_addresses.has_value() && !contact.email_addresses.value().items.empty()) {
            yyjson_mut_val *addresses = yyjson_mut_obj_add_arr(doc, item, "email_addresses");
            for (const EmailAddress &address : contact.email_addresses.value().items) {
                append_text(doc, addresses, address.text);
            }
        }
        if (contact.telephone_numbers.has_value() &&
            !contact.telephone_numbers.value().items.empty()) {
            yyjson_mut_val *numbers = yyjson_mut_obj_add_arr(doc, item, "telephone_numbers");
            for (const Text &number : contact.telephone_numbers.value().items) {
                append_text(doc, numbers, number.text);
            }
        }
    }
}

static void put_algorithm_support(yyjson_mut_doc *doc, yyjson_mut_val *root,
                                  const AlgorithmSupport &value) {
    yyjson_mut_val *support = yyjson_mut_obj_add_obj(doc, root, "algorithm_support");
    if (value.digest_methods.has_value()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, support, "digest_methods");
        for (DigestMethod method : value.digest_methods.value().items) {
            append_text(doc, array, digest_method_word(method));
        }
    }
    if (value.signing_methods.has_value()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, support, "signing_methods");
        for (const SigningMethodSupport &method : value.signing_methods.value().items) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            put_word(doc, item, "method", signature_method_word(method.method));
            if (method.min_key_bits.has_value()) {
                yyjson_mut_obj_add_int(doc, item, "min_key_bits",
                                       method.min_key_bits.value().number);
            }
            if (method.max_key_bits.has_value()) {
                yyjson_mut_obj_add_int(doc, item, "max_key_bits",
                                       method.max_key_bits.value().number);
            }
        }
    }
}

void put_saml_descriptor_members(yyjson_mut_doc *doc, yyjson_mut_val *root,
                                 const SamlDescriptor &descriptor) {
    const SamlForm &form = descriptor.form;
    put_word(doc, root, "role", role_text(role_of(form)));
    put_text(doc, root, "entity_id", entity_id_of(form));
    switch (role_of(form)) {
    case SpDescriptor::role:
        put_sp_head(doc, root, std::get<SpDescriptor>(form));
        break;
    case IdpDescriptor::role:
        put_idp_head(doc, root, std::get<IdpDescriptor>(form));
        break;
    }
    put_single_logout_services(doc, root,
                               single_logout_services_of(form).value_or(SingleLogoutServices{}));
    const std::optional<NameIdFormats> &name_id_formats = name_id_formats_of(form);
    if (name_id_formats.has_value() && !name_id_formats.value().items.empty()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, root, "name_id_formats");
        for (const Uri &format : name_id_formats.value().items) {
            append_text(doc, array, format.text);
        }
    }
    const std::optional<UiInfo> &ui_info = ui_info_of(form);
    if (ui_info.has_value()) {
        yyjson_mut_obj_add_val(doc, root, "ui_info", encode_ui_info(doc, ui_info.value()));
    }
    switch (role_of(form)) {
    case SpDescriptor::role:
        put_sp_members(doc, root, std::get<SpDescriptor>(form));
        break;
    case IdpDescriptor::role:
        put_idp_members(doc, root, std::get<IdpDescriptor>(form));
        break;
    }
    const std::optional<std::vector<ExtensionElement1>> &role_extensions = role_extensions_of(form);
    if (role_extensions.has_value()) {
        yyjson_mut_obj_add_val(doc, root, "role_extensions",
                               encode_extensions_1(doc, role_extensions.value()));
    }
    const std::optional<Organization> &organization_member = organization_of(form);
    if (organization_member.has_value()) {
        const Organization &organization = organization_member.value();
        yyjson_mut_val *object = yyjson_mut_obj_add_obj(doc, root, "organization");
        put_localized_texts(doc, object, "names", organization.names);
        put_localized_texts(doc, object, "display_names", organization.display_names);
        put_localized_urls(doc, object, "urls", organization.urls);
    }
    put_contacts(doc, root, contacts_of(form).value_or(Contacts{}));
    const std::optional<Registration> &registration_member = registration_of(form);
    if (registration_member.has_value()) {
        const Registration &value = registration_member.value();
        yyjson_mut_val *registration = yyjson_mut_obj_add_obj(doc, root, "registration");
        put_text(doc, registration, "authority", value.authority.text);
        put_optional_text(doc, registration, "instant", value.instant);
        put_localized_urls(doc, registration, "policies", value.policies.value_or(LocalizedUrls{}));
    }
    put_entity_attributes(doc, root,
                          entity_attributes_of(form).value_or(std::vector<DescriptorAttribute>{}));
    const std::optional<AlgorithmSupport> &algorithm_support = algorithm_support_of(form);
    if (algorithm_support.has_value()) {
        put_algorithm_support(doc, root, algorithm_support.value());
    }
    const std::optional<std::vector<ExtensionElement1>> &entity_extensions =
        entity_extensions_of(form);
    if (entity_extensions.has_value()) {
        yyjson_mut_obj_add_val(doc, root, "entity_extensions",
                               encode_extensions_1(doc, entity_extensions.value()));
    }
}

} // namespace json
