// The description of the metadata document of a peer: metadata_description of content.hpp,
// and the facts of a published entity: entity_facts of entity_facts.hpp.
#include "content.hpp"

#include <cstdint>
#include <string>

#include "content_extensions.hpp"
#include "descriptor_forms.hpp"
#include "entity_facts.hpp"
#include "limits.hpp"
#include "metadata_description.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
#include "value_prefix.hpp"
#include "xml/parts.hpp"
#include "xml/xml.hpp"

static const char NS_XS[] = "http://www.w3.org/2001/XMLSchema";

// ---- The description of a metadata document ----
//
// The description has the names and the forms of the descriptor (descriptor_model.hpp).
// A metadata file that the verification accepts must also give a description: the
// functions below refuse nothing. The rules for each value (SPECIFICATION.md, section 9.8):
// - A text has no white space at its start and its end.
// - A value that does not have its form in descriptor.schema.json is not in the result.
//   descriptor_forms.hpp has the forms, which the decoder of the descriptor also uses.
// - An object that then does not have a necessary member is not in the result.
// - A list with no item is not in the result. An item after the maximum of a list is not
//   in it, and an item that is equal to an earlier item of a list of unique items is not
//   in it.

// The binding of idpdisc:DiscoveryResponse.
static const char DISCOVERY_BINDING[] =
    "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol";

// The definition `text` of the descriptor: 1 to 2048 characters. Nothing if the text does
// not have that form.
static std::optional<std::string> text_value(std::string_view text) {
    if (text.empty() || !is_xml_text_within(text, 2048) || !is_text(text)) {
        return std::nullopt;
    }
    return std::string(text);
}

// The value of the definition `text` in the model.
static Text to_text(const std::string &text) {
    return Text{.text = text};
}

// The value of the definition `uri` in the model.
static Uri to_uri(const std::string &text) {
    return Uri{.text = text};
}

// The value of the definition `http_url` in the model.
static HttpUrl to_http_url(const std::string &text) {
    return HttpUrl{.text = text};
}

// The definition `uri`: an absolute URI of 2048 characters at most.
static std::optional<std::string> uri_value(std::string_view text) {
    if (!is_xml_text_within(text, 2048) || !is_uri(text)) {
        return std::nullopt;
    }
    return std::string(text);
}

// The definition `http_url`: an http or https URL of 2048 characters at most.
static std::optional<std::string> http_url_value(std::string_view text) {
    if (!is_xml_text_within(text, 2048) || !is_http_url(text)) {
        return std::nullopt;
    }
    return std::string(text);
}

// The definition `lang`: a language tag. It is never "".
static std::optional<std::string> lang_value(std::string_view text) {
    if (!is_xml_text_within(text, 64) || !is_lang(text)) {
        return std::nullopt;
    }
    return std::string(text);
}

// A token of `maximum` characters at most: text with no white space.
static bool is_token_within(std::string_view text, size_t maximum) {
    return is_xml_text_within(text, maximum) && is_token(text);
}

// The xs:boolean lexical space: "true", "false", "1" and "0", with or without white space
// around the value. Nothing for another value.
static std::optional<bool> boolean_value(std::string_view text) {
    std::string_view value = trim(text);
    if (value == "true" || value == "1") {
        return true;
    }
    if (value == "false" || value == "0") {
        return false;
    }
    return std::nullopt;
}

// A whole number of `minimum` to `maximum`, with or without white space around it.
static std::optional<int64_t> number_in_range(std::string_view text, int64_t minimum,
                                              int64_t maximum) {
    std::string_view value = trim(text);
    if (value.empty() || value.size() > 9 ||
        value.find_first_not_of("0123456789") != std::string::npos) {
        return std::nullopt;
    }
    int64_t number = std::stoll(std::string(value));
    if (number < minimum || number > maximum) {
        return std::nullopt;
    }
    return number;
}

// An index of an indexed endpoint or service: xs:unsignedShort, 0 to 65535.
static std::optional<int64_t> index_value(std::string_view text) {
    return number_in_range(text, 0, 65535);
}

// MinKeySize or MaxKeySize of alg:SigningMethod: 256 to 16384 bits.
static std::optional<KeyBits> key_bits_value(std::string_view text) {
    std::optional<int64_t> number = number_in_range(text, 256, 16384);
    if (!number.has_value()) {
        return std::nullopt;
    }
    return KeyBits{.number = number.value()};
}

// The text that is directly in the element, with no white space at its start and its end.
// The text of a child element is not in it.
static std::string own_trimmed_text(xml::Node element) {
    return std::string(trim(element.own_text()));
}

// Adds `text` to `list` if the list does not have it and has less than `maximum` items.
static void add_unique(std::vector<std::string> &list, const std::string &text, size_t maximum) {
    if (list.size() >= maximum) {
        return;
    }
    for (const std::string &item : list) {
        if (item == text) {
            return;
        }
    }
    list.push_back(text);
}

// The text and the xml:lang of an element. Nothing if one of the two does not have its
// form: so a text with no xml:lang is not in the result.
static std::optional<LocalizedText> localized_text(xml::Node element) {
    std::optional<std::string> lang = element.attr(xml::XML.lang).and_then(lang_value);
    std::optional<std::string> text = text_value(own_trimmed_text(element));
    if (!lang.has_value() || !text.has_value()) {
        return std::nullopt;
    }
    LocalizedText result = {.lang = {.text = lang.value()}, .text = {.text = text.value()}};
    return result;
}

// The URL and the xml:lang of an element. Nothing if one of the two does not have its form.
static std::optional<LocalizedUrl> localized_url(xml::Node element) {
    std::optional<std::string> lang = element.attr(xml::XML.lang).and_then(lang_value);
    std::optional<std::string> url = http_url_value(own_trimmed_text(element));
    if (!lang.has_value() || !url.has_value()) {
        return std::nullopt;
    }
    LocalizedUrl result = {.lang = {.text = lang.value()}, .url = {.text = url.value()}};
    return result;
}

// The localized texts of the children with this name: 32 at most.
static LocalizedTexts localized_texts(xml::Node parent, const xml::Name &name) {
    LocalizedTexts texts;
    for (xml::Node child : parent.children(name)) {
        std::optional<LocalizedText> text = localized_text(child);
        if (text.has_value() && texts.items.size() < LocalizedTexts::max_items) {
            texts.items.push_back(text.value());
        }
    }
    return texts;
}

// The localized URLs of the children with this name: 32 at most.
static LocalizedUrls localized_urls(xml::Node parent, const xml::Name &name) {
    LocalizedUrls urls;
    for (xml::Node child : parent.children(name)) {
        std::optional<LocalizedUrl> url = localized_url(child);
        if (url.has_value() && urls.items.size() < LocalizedUrls::max_items) {
            urls.items.push_back(url.value());
        }
    }
    return urls;
}

// ---- Attributes ----

// A saml:AttributeValue: text with no xsi:type, or with the xsi:type xs:string or
// xs:anyURI whose namespace prefix the verified metadata signature covers. If the signature
// does not cover the prefix, the value is text: exclusive canonicalization does not include a
// declaration that only an attribute value uses unless the effective PrefixList names the
// prefix (SPECIFICATION.md, section 6.3.1). Nothing for a value with a child element, with
// xsi:nil, or with another type.
static std::optional<DescriptorAttributeValue>
describe_attribute_value(xml::Node element, const ValuePrefixCoverage &coverage) {
    xml::ElementParts parts = xml::element_parts(element);
    if (!parts.elements.empty() || element.attr(xml::XSI.nil).has_value()) {
        return std::nullopt;
    }
    std::string text(trim(parts.text));
    if (!is_xml_text_within(text, 4096) || !is_text(text)) {
        return std::nullopt;
    }
    std::optional<std::string_view> type = element.attr(xml::XSI.type);
    if (!type.has_value()) {
        return TextValue{.text = {.text = text}};
    }
    std::string qname(trim(type.value()));
    std::string prefix;
    std::string local = qname;
    size_t colon = qname.find(':');
    if (colon != std::string::npos) {
        prefix = qname.substr(0, colon);
        local = qname.substr(colon + 1);
    }
    if (!covers_value_prefix(coverage, prefix)) {
        return TextValue{.text = {.text = text}};
    }
    std::optional<std::string> uri = xml::prefix_namespace(element, prefix);
    std::optional<XsiType> xsi_type = xsi_type_from_name(local);
    if (uri != NS_XS || !xsi_type.has_value()) {
        return std::nullopt;
    }
    return TypedTextValue{
        .xsi_type = {.namespace_uri = XsiNamespace::XML_SCHEMA, .name = xsi_type.value()},
        .text = {.text = text},
    };
}

// The saml:AttributeValue children of an element: 64 at most.
static std::vector<DescriptorAttributeValue>
describe_attribute_values(xml::Node element, const ValuePrefixCoverage &coverage) {
    std::vector<DescriptorAttributeValue> values;
    for (xml::Node child : element.children(xml::SAML.AttributeValue)) {
        std::optional<DescriptorAttributeValue> value = describe_attribute_value(child, coverage);
        if (value.has_value() && values.size() < 64) {
            values.push_back(value.value());
        }
    }
    return values;
}

// A saml:Attribute. Nothing if it has no Name of the form `text`.
static std::optional<DescriptorAttribute> describe_attribute(xml::Node element,
                                                             const ValuePrefixCoverage &coverage) {
    std::optional<std::string> name = element.attr("Name").transform(trim).and_then(text_value);
    if (!name.has_value()) {
        return std::nullopt;
    }
    DescriptorAttribute attribute = {
        .name = to_text(name.value()),
        .name_format =
            element.attr("NameFormat").transform(trim).and_then(uri_value).transform(to_uri),
        .friendly_name =
            element.attr("FriendlyName").transform(trim).and_then(text_value).transform(to_text),
        .values = {.items = describe_attribute_values(element, coverage)},
    };
    return attribute;
}

// The saml:Attribute children of `parent` that have a value: 64 at most. An item of
// entity_attributes needs a value.
static std::vector<DescriptorAttribute>
describe_entity_attributes(xml::Node parent, const ValuePrefixCoverage &coverage) {
    std::vector<DescriptorAttribute> attributes;
    for (xml::Node child : parent.children(xml::SAML.Attribute)) {
        std::optional<DescriptorAttribute> attribute = describe_attribute(child, coverage);
        if (!attribute.has_value() || attributes.size() >= 64) {
            continue;
        }
        if (attribute.value().values.items.empty()) {
            continue;
        }
        attributes.push_back(attribute.value());
    }
    return attributes;
}

// The saml:Attribute children of an identity provider: 64 at most. The values are
// optional.
static std::vector<AttributeDeclaration>
describe_attribute_declarations(xml::Node parent, const ValuePrefixCoverage &coverage) {
    std::vector<AttributeDeclaration> attributes;
    for (xml::Node child : parent.children(xml::SAML.Attribute)) {
        std::optional<DescriptorAttribute> attribute = describe_attribute(child, coverage);
        if (!attribute.has_value() || attributes.size() >= 64) {
            continue;
        }
        AttributeDeclaration declaration = {
            .name = attribute.value().name,
            .name_format = attribute.value().name_format,
            .friendly_name = attribute.value().friendly_name,
        };
        if (!attribute.value().values.items.empty()) {
            declaration.values = attribute.value().values;
        }
        attributes.push_back(declaration);
    }
    return attributes;
}

// An md:RequestedAttribute. Nothing if it has no Name of the form `text`, or if its
// isRequired is not a boolean. An element with no isRequired has false, the default of
// the XML schema.
static std::optional<RequestedAttribute>
describe_requested_attribute(xml::Node element, const ValuePrefixCoverage &coverage) {
    std::optional<std::string> name = element.attr("Name").transform(trim).and_then(text_value);
    std::optional<bool> is_required = false;
    std::optional<std::string_view> required_text = element.attr("isRequired");
    if (required_text.has_value()) {
        is_required = boolean_value(required_text.value());
    }
    if (!name.has_value() || !is_required.has_value()) {
        return std::nullopt;
    }
    RequestedAttribute attribute = {
        .name = to_text(name.value()),
        .name_format =
            element.attr("NameFormat").transform(trim).and_then(uri_value).transform(to_uri),
        .friendly_name =
            element.attr("FriendlyName").transform(trim).and_then(text_value).transform(to_text),
        .is_required = is_required.value(),
    };
    std::vector<DescriptorAttributeValue> values = describe_attribute_values(element, coverage);
    if (!values.empty()) {
        attribute.values = AttributeValues{.items = values};
    }
    return attribute;
}

// ---- Endpoints and services ----

// The isDefault attribute of an indexed item: nothing if the element has none. A value
// that is not a boolean gives the error: the caller leaves the item out.
struct DefaultFlag {
    std::optional<bool> is_default;
    bool correct = true;
};

static DefaultFlag default_flag(xml::Node element) {
    std::optional<std::string_view> text = element.attr("isDefault");
    if (!text.has_value()) {
        return {};
    }
    std::optional<bool> value = boolean_value(text.value());
    DefaultFlag flag = {.is_default = value, .correct = value.has_value()};
    return flag;
}

// The index in `indexes` at the default position of `defaults` (SAML Metadata 2.2.3, with
// default_position of descriptor.hpp). `indexes` is not empty.
static int64_t default_index(const std::vector<int64_t> &indexes,
                             const std::vector<std::optional<bool>> &defaults) {
    return indexes[default_position(defaults).value_or(0)];
}

// The assertion consumer services of the process: the endpoints of the kind with the
// binding HTTP-POST. An endpoint with no index is not in the list: the model needs one.
static AssertionConsumerServices describe_assertion_consumer_services(const RoleDescriptor &role) {
    AssertionConsumerServices services;
    std::vector<int64_t> indexes;
    std::vector<std::optional<bool>> defaults;
    for (const Endpoint &endpoint : role.endpoints) {
        if (endpoint.kind != EndpointKind::ASSERTION_CONSUMER_SERVICE ||
            endpoint.binding != Binding::POST) {
            continue;
        }
        std::optional<std::string> location = http_url_value(endpoint.location);
        bool has_index = endpoint.index.has_value() && endpoint.index.value() <= 65535;
        if (!location.has_value() || !has_index ||
            services.endpoints.items.size() >= services.endpoints.max_items) {
            continue;
        }
        services.endpoints.items.push_back({
            .index = {.number = endpoint.index.value()},
            .binding = AssertionConsumerBinding::POST,
            .location = {.text = location.value()},
        });
        indexes.push_back(endpoint.index.value());
        defaults.push_back(endpoint.is_default);
    }
    if (!indexes.empty()) {
        services.default_index = {.number = default_index(indexes, defaults)};
    }
    return services;
}

// The single sign-on services of the process: 16 at most.
static SingleSignOnServices describe_single_sign_on_services(const RoleDescriptor &role) {
    SingleSignOnServices services;
    for (const Endpoint &endpoint : role.endpoints) {
        if (endpoint.kind != EndpointKind::SINGLE_SIGN_ON_SERVICE) {
            continue;
        }
        std::optional<std::string> location = http_url_value(endpoint.location);
        if (location.has_value() && services.items.size() < services.max_items) {
            services.items.push_back(
                {.binding = endpoint.binding, .location = to_http_url(location.value())});
        }
    }
    return services;
}

// The single logout services of the process: 16 at most.
static std::vector<SingleLogoutService>
describe_single_logout_services(const RoleDescriptor &role) {
    std::vector<SingleLogoutService> services;
    for (const Endpoint &endpoint : role.endpoints) {
        if (endpoint.kind != EndpointKind::SINGLE_LOGOUT_SERVICE) {
            continue;
        }
        std::optional<std::string> location = http_url_value(endpoint.location);
        if (!location.has_value() || services.size() >= 16) {
            continue;
        }
        SingleLogoutService service = {
            .binding = endpoint.binding,
            .location = to_http_url(location.value()),
            .response_location =
                endpoint.response_location.and_then(http_url_value).transform(to_http_url),
        };
        services.push_back(service);
    }
    return services;
}

// An md:AttributeConsumingService. Nothing if it has no index, no name or no requested
// attribute.
static std::optional<AttributeConsumingService>
describe_attribute_consuming_service(xml::Node element, const ValuePrefixCoverage &coverage) {
    std::optional<int64_t> index = element.attr("index").and_then(index_value);
    if (!index.has_value()) {
        return std::nullopt;
    }
    AttributeConsumingService service = {
        .index = {.number = index.value()},
        .names = localized_texts(element, xml::MD.ServiceName),
    };
    LocalizedTexts descriptions = localized_texts(element, xml::MD.ServiceDescription);
    if (!descriptions.items.empty()) {
        service.descriptions = descriptions;
    }
    for (xml::Node child : element.children(xml::MD.RequestedAttribute)) {
        std::optional<RequestedAttribute> attribute = describe_requested_attribute(child, coverage);
        if (attribute.has_value() &&
            service.requested_attributes.items.size() < service.requested_attributes.max_items) {
            service.requested_attributes.items.push_back(attribute.value());
        }
    }
    if (service.names.items.empty() || service.requested_attributes.items.empty()) {
        return std::nullopt;
    }
    return service;
}

// The md:AttributeConsumingService elements of a service provider: 64 at most. Nothing if
// none has its form.
static std::optional<AttributeConsumingServices>
describe_attribute_consuming_services(xml::Node role_element, const ValuePrefixCoverage &coverage) {
    AttributeConsumingServices services;
    std::vector<int64_t> indexes;
    std::vector<std::optional<bool>> defaults;
    for (xml::Node child : role_element.children(xml::MD.AttributeConsumingService)) {
        std::optional<AttributeConsumingService> service =
            describe_attribute_consuming_service(child, coverage);
        DefaultFlag flag = default_flag(child);
        if (!service.has_value() || !flag.correct ||
            services.services.items.size() >= services.services.max_items) {
            continue;
        }
        services.services.items.push_back(service.value());
        indexes.push_back(service.value().index.number);
        defaults.push_back(flag.is_default);
    }
    if (services.services.items.empty()) {
        return std::nullopt;
    }
    services.default_index = {.number = default_index(indexes, defaults)};
    return services;
}

// The idpdisc:DiscoveryResponse elements of md:Extensions of a service provider: 64 at
// most. Nothing if none has its form.
static std::optional<DiscoveryResponses> describe_discovery_responses(xml::Node extensions) {
    DiscoveryResponses responses;
    std::vector<int64_t> indexes;
    std::vector<std::optional<bool>> defaults;
    for (xml::Node child : extensions.children(xml::IDPDISC.DiscoveryResponse)) {
        bool binding = child.attr("Binding").transform(trim) == DISCOVERY_BINDING;
        std::optional<int64_t> index = child.attr("index").and_then(index_value);
        std::optional<std::string> location =
            child.attr("Location").transform(trim).and_then(http_url_value);
        DefaultFlag flag = default_flag(child);
        bool correct = binding && index.has_value() && location.has_value() && flag.correct;
        if (!correct || responses.endpoints.items.size() >= responses.endpoints.max_items) {
            continue;
        }
        responses.endpoints.items.push_back(
            {.index = {.number = index.value()}, .location = to_http_url(location.value())});
        indexes.push_back(index.value());
        defaults.push_back(flag.is_default);
    }
    if (responses.endpoints.items.empty()) {
        return std::nullopt;
    }
    responses.default_index = {.number = default_index(indexes, defaults)};
    return responses;
}

// ---- mdui, shibmd ----

// An mdui:Keywords. A '+' in a keyword of the XML is a space in the JSON. Nothing if it has
// no xml:lang or no keyword of its form.
static std::optional<Keywords> describe_keywords(xml::Node element) {
    std::optional<std::string> lang = element.attr(xml::XML.lang).and_then(lang_value);
    if (!lang.has_value()) {
        return std::nullopt;
    }
    std::vector<std::string> words;
    for (const std::string &word : split_words(element.own_text())) {
        std::string keyword;
        for (char character : word) {
            if (character == '+') {
                keyword += ' ';
            } else {
                keyword += character;
            }
        }
        if (is_xml_text_within(keyword, 256) && is_keyword(keyword)) {
            add_unique(words, keyword, KeywordTexts::max_items);
        }
    }
    if (words.empty()) {
        return std::nullopt;
    }
    Keywords keywords = {.lang = {.text = lang.value()}};
    for (const std::string &word : words) {
        keywords.words.items.push_back({.text = word});
    }
    return keywords;
}

// The width or the height of a logo, in pixels: 1 to 100000.
static std::optional<int64_t> pixels_value(std::string_view text) {
    return number_in_range(text, 1, 100000);
}

// An mdui:Logo. Nothing if its URL, its width or its height does not have its form. An
// xml:lang that does not have its form is not in the result.
static std::optional<Logo> describe_logo(xml::Node element) {
    std::string url = own_trimmed_text(element);
    std::optional<int64_t> width = element.attr("width").and_then(pixels_value);
    std::optional<int64_t> height = element.attr("height").and_then(pixels_value);
    bool correct_url = is_xml_text_within(url, 65536) && is_logo_url(url);
    if (!correct_url || !width.has_value() || !height.has_value()) {
        return std::nullopt;
    }
    Logo logo = {
        .url = {.text = url},
        .width_pixels = {.number = width.value()},
        .height_pixels = {.number = height.value()},
    };
    std::optional<std::string> lang = element.attr(xml::XML.lang).and_then(lang_value);
    if (lang.has_value()) {
        logo.lang = Lang{.text = lang.value()};
    }
    return logo;
}

// The mdui:UIInfo of a role. Nothing if no list has an item.
static std::optional<UiInfo> describe_ui_info(xml::Node element) {
    LocalizedTexts display_names = localized_texts(element, xml::MDUI.DisplayName);
    LocalizedTexts descriptions = localized_texts(element, xml::MDUI.Description);
    LocalizedUrls information_urls = localized_urls(element, xml::MDUI.InformationURL);
    LocalizedUrls privacy_statement_urls = localized_urls(element, xml::MDUI.PrivacyStatementURL);
    KeywordLists keywords;
    for (xml::Node child : element.children(xml::MDUI.Keywords)) {
        std::optional<Keywords> item = describe_keywords(child);
        if (item.has_value() && keywords.items.size() < KeywordLists::max_items) {
            keywords.items.push_back(item.value());
        }
    }
    Logos logos;
    for (xml::Node child : element.children(xml::MDUI.Logo)) {
        std::optional<Logo> logo = describe_logo(child);
        if (logo.has_value() && logos.items.size() < Logos::max_items) {
            logos.items.push_back(logo.value());
        }
    }
    UiInfo info;
    if (!display_names.items.empty()) {
        info.display_names = display_names;
    }
    if (!descriptions.items.empty()) {
        info.descriptions = descriptions;
    }
    if (!keywords.items.empty()) {
        info.keywords = keywords;
    }
    if (!information_urls.items.empty()) {
        info.information_urls = information_urls;
    }
    if (!privacy_statement_urls.items.empty()) {
        info.privacy_statement_urls = privacy_statement_urls;
    }
    if (!logos.items.empty()) {
        info.logos = logos;
    }
    if (info == UiInfo{}) {
        return std::nullopt;
    }
    return info;
}

// The mdui:DiscoHints of an identity provider. Nothing if no list has an item.
static std::optional<DiscoHints> describe_disco_hints(xml::Node element) {
    std::vector<std::string> ip_hints;
    for (xml::Node child : element.children(xml::MDUI.IPHint)) {
        std::string hint = own_trimmed_text(child);
        if (is_token_within(hint, 64)) {
            add_unique(ip_hints, hint, 64);
        }
    }
    std::vector<std::string> domain_hints;
    for (xml::Node child : element.children(xml::MDUI.DomainHint)) {
        std::string hint = own_trimmed_text(child);
        if (is_token_within(hint, 255)) {
            add_unique(domain_hints, hint, 64);
        }
    }
    std::vector<std::string> geolocation_hints;
    for (xml::Node child : element.children(xml::MDUI.GeolocationHint)) {
        std::string hint = own_trimmed_text(child);
        if (is_xml_text_within(hint, 255) && is_uri(hint)) {
            add_unique(geolocation_hints, hint, 64);
        }
    }
    DiscoHints hints;
    if (!ip_hints.empty()) {
        IpHints list;
        for (const std::string &hint : ip_hints) {
            list.items.push_back({.text = hint});
        }
        hints.ip_hints = list;
    }
    if (!domain_hints.empty()) {
        DomainHints list;
        for (const std::string &hint : domain_hints) {
            list.items.push_back({.text = hint});
        }
        hints.domain_hints = list;
    }
    if (!geolocation_hints.empty()) {
        GeolocationHints list;
        for (const std::string &hint : geolocation_hints) {
            list.items.push_back({.text = hint});
        }
        hints.geolocation_hints = list;
    }
    if (hints == DiscoHints{}) {
        return std::nullopt;
    }
    return hints;
}

// The shibmd:Scope elements of md:Extensions of an identity provider: 64 at most, each one
// time. Nothing for a scope whose regexp is not a boolean.
static std::vector<Scope> describe_scopes(xml::Node extensions) {
    std::vector<Scope> scopes;
    for (xml::Node child : extensions.children(xml::SHIBMD.Scope)) {
        std::optional<bool> regexp = false;
        std::optional<std::string_view> regexp_text = child.attr("regexp");
        if (regexp_text.has_value()) {
            regexp = boolean_value(regexp_text.value());
        }
        std::string text = own_trimmed_text(child);
        if (!regexp.has_value() || scopes.size() >= 64) {
            continue;
        }
        Scope scope = LiteralScope{.value = {.text = text}};
        bool correct = is_token_within(text, 255);
        if (regexp.value()) {
            scope = RegexpScope{.pattern = {.text = text}};
            correct = is_token_within(text, 1024);
        }
        bool known = false;
        for (const Scope &other : scopes) {
            if (other == scope) {
                known = true;
            }
        }
        if (correct && !known) {
            scopes.push_back(scope);
        }
    }
    return scopes;
}

// ---- The entity descriptor ----

// An md:Organization. Nothing if one of its three lists has no item: the model needs them.
static std::optional<Organization> describe_organization(xml::Node element) {
    Organization organization = {
        .names = localized_texts(element, xml::MD.OrganizationName),
        .display_names = localized_texts(element, xml::MD.OrganizationDisplayName),
        .urls = localized_urls(element, xml::MD.OrganizationURL),
    };
    if (organization.names.items.empty() || organization.display_names.items.empty() ||
        organization.urls.items.empty()) {
        return std::nullopt;
    }
    return organization;
}

// An md:ContactPerson. Nothing if its contactType is not a word of the model.
static std::optional<Contact> describe_contact(xml::Node element) {
    std::optional<ContactType> type =
        element.attr("contactType").transform(trim).and_then(contact_type_from_text);
    if (!type.has_value()) {
        return std::nullopt;
    }
    Contact contact = {
        .type = type.value(),
        .company = element.find_child(xml::MD.Company)
                       .transform(own_trimmed_text)
                       .and_then(text_value)
                       .transform(to_text),
        .given_name = element.find_child(xml::MD.GivenName)
                          .transform(own_trimmed_text)
                          .and_then(text_value)
                          .transform(to_text),
        .sur_name = element.find_child(xml::MD.SurName)
                        .transform(own_trimmed_text)
                        .and_then(text_value)
                        .transform(to_text),
    };
    std::vector<std::string> email_addresses;
    for (xml::Node child : element.children(xml::MD.EmailAddress)) {
        std::string address = own_trimmed_text(child);
        if (is_xml_text_within(address, 1024) && is_mailto(address)) {
            add_unique(email_addresses, address, 8);
        }
    }
    if (!email_addresses.empty()) {
        EmailAddresses addresses;
        for (const std::string &address : email_addresses) {
            addresses.items.push_back({.text = address});
        }
        contact.email_addresses = addresses;
    }
    std::vector<std::string> telephone_numbers;
    for (xml::Node child : element.children(xml::MD.TelephoneNumber)) {
        std::optional<std::string> number = text_value(own_trimmed_text(child));
        if (number.has_value()) {
            add_unique(telephone_numbers, number.value(), 8);
        }
    }
    if (!telephone_numbers.empty()) {
        TelephoneNumbers numbers;
        for (const std::string &number : telephone_numbers) {
            numbers.items.push_back(to_text(number));
        }
        contact.telephone_numbers = numbers;
    }
    return contact;
}

// An mdrpi:RegistrationInfo. Nothing if it has no registrationAuthority of its form. A
// registrationInstant that is not a UTC time with seconds and "Z" is not in the result.
static std::optional<Registration> describe_registration(xml::Node element) {
    std::optional<std::string> authority =
        element.attr("registrationAuthority").transform(trim).and_then(uri_value);
    if (!authority.has_value()) {
        return std::nullopt;
    }
    Registration registration = {.authority = to_uri(authority.value())};
    LocalizedUrls policies = localized_urls(element, xml::MDRPI.RegistrationPolicy);
    if (!policies.items.empty()) {
        registration.policies = policies;
    }
    std::optional<std::string_view> instant = element.attr("registrationInstant").transform(trim);
    if (instant.has_value() && is_utc_time(instant.value())) {
        registration.instant = UtcTime{.text = std::string(instant.value())};
    }
    return registration;
}

// The alg:DigestMethod and alg:SigningMethod elements of md:Extensions of the entity. An
// algorithm that the process does not permit is not in the result. Nothing if no list has
// an item.
static std::optional<AlgorithmSupport> describe_algorithm_support(xml::Node extensions) {
    std::vector<DigestMethod> digest_methods;
    for (xml::Node child : extensions.children(xml::ALG.DigestMethod)) {
        std::optional<DigestMethod> method =
            child.attr("Algorithm").transform(trim).and_then(digest_method_from_uri);
        bool known = false;
        for (DigestMethod other : digest_methods) {
            if (method == other) {
                known = true;
            }
        }
        if (method.has_value() && !known && digest_methods.size() < 8) {
            digest_methods.push_back(method.value());
        }
    }
    std::vector<SigningMethodSupport> signing_methods;
    for (xml::Node child : extensions.children(xml::ALG.SigningMethod)) {
        std::optional<SignatureMethod> method =
            child.attr("Algorithm").transform(trim).and_then(signature_method_from_uri);
        if (!method.has_value() || signing_methods.size() >= 16) {
            continue;
        }
        SigningMethodSupport entry = {
            .method = method.value(),
            .min_key_bits = child.attr("MinKeySize").and_then(key_bits_value),
            .max_key_bits = child.attr("MaxKeySize").and_then(key_bits_value),
        };
        signing_methods.push_back(entry);
    }
    if (digest_methods.empty() && signing_methods.empty()) {
        return std::nullopt;
    }
    AlgorithmSupport support;
    if (!digest_methods.empty()) {
        support.digest_methods = DigestMethods{.items = digest_methods};
    }
    if (!signing_methods.empty()) {
        support.signing_methods = SigningMethods{.items = signing_methods};
    }
    return support;
}

// ---- The roles ----

// The members of a projection that the two roles have.
struct DescribedCommon {
    std::string entity_id;
    std::vector<SingleLogoutService> single_logout_services;
    std::vector<std::string> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<ExtensionList1> role_extensions;
    std::optional<Organization> organization;
    std::vector<Contact> contacts;
    std::optional<Registration> registration;
    std::vector<DescriptorAttribute> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<ExtensionList1> entity_extensions;
};

// The name ID formats of the model.
static NameIdFormats name_id_formats_of(const std::vector<std::string> &formats) {
    NameIdFormats result;
    for (const std::string &format : formats) {
        result.items.push_back(to_uri(format));
    }
    return result;
}

static SpDescriptor describe_sp(const DescribedCommon &common, const RoleDescriptor &role,
                                xml::Node role_element, const ValuePrefixCoverage &coverage) {
    xml::Node extensions = role_element.find_child(xml::MD.Extensions).value_or(xml::MISSING);
    SpDescriptor sp = {
        .entity_id = {.text = common.entity_id},
        .authn_requests_signed = role.authn_requests_signed,
        .want_assertions_signed = role.want_assertions_signed,
        .assertion_consumer_services = describe_assertion_consumer_services(role),
        .ui_info = common.ui_info,
        .attribute_consuming_services =
            describe_attribute_consuming_services(role_element, coverage),
        .discovery_responses = describe_discovery_responses(extensions),
        .role_extensions = common.role_extensions,
        .organization = common.organization,
        .registration = common.registration,
        .algorithm_support = common.algorithm_support,
        .entity_extensions = common.entity_extensions,
    };
    if (!common.single_logout_services.empty()) {
        sp.single_logout_services = SingleLogoutServices{.items = common.single_logout_services};
    }
    if (!common.name_id_formats.empty()) {
        sp.name_id_formats = name_id_formats_of(common.name_id_formats);
    }
    if (role.node_country.has_value() || role.sp_type.has_value()) {
        SpEidas eidas = {.sp_type = role.sp_type};
        if (role.node_country.has_value()) {
            eidas.node_country = NodeCountry{.text = role.node_country.value()};
        }
        sp.eidas = eidas;
    }
    if (!common.contacts.empty()) {
        sp.contacts = Contacts{.items = common.contacts};
    }
    if (!common.entity_attributes.empty()) {
        sp.entity_attributes = EntityAttributes{.items = common.entity_attributes};
    }
    return sp;
}

static IdpDescriptor describe_idp(const DescribedCommon &common, const RoleDescriptor &role,
                                  xml::Node role_element, const ValuePrefixCoverage &coverage) {
    xml::Node extensions = role_element.find_child(xml::MD.Extensions).value_or(xml::MISSING);
    IdpDescriptor idp = {
        .entity_id = {.text = common.entity_id},
        .want_authn_requests_signed = role.want_authn_requests_signed,
        .single_sign_on_services = describe_single_sign_on_services(role),
        .ui_info = common.ui_info,
        .disco_hints = extensions.find_child(xml::MDUI.DiscoHints).and_then(describe_disco_hints),
        .role_extensions = common.role_extensions,
        .organization = common.organization,
        .registration = common.registration,
        .algorithm_support = common.algorithm_support,
        .entity_extensions = common.entity_extensions,
    };
    if (!common.single_logout_services.empty()) {
        idp.single_logout_services = SingleLogoutServices{.items = common.single_logout_services};
    }
    if (!common.name_id_formats.empty()) {
        idp.name_id_formats = name_id_formats_of(common.name_id_formats);
    }
    std::vector<AttributeDeclaration> attributes =
        describe_attribute_declarations(role_element, coverage);
    if (!attributes.empty()) {
        idp.attributes = AttributeDeclarations{.items = attributes};
    }
    std::vector<Scope> scopes = describe_scopes(extensions);
    if (!scopes.empty()) {
        idp.scopes = Scopes{.items = scopes};
    }
    if (role.node_country.has_value()) {
        idp.eidas = IdpEidas{.node_country = {.text = role.node_country.value()}};
    }
    if (!common.contacts.empty()) {
        idp.contacts = Contacts{.items = common.contacts};
    }
    if (!common.entity_attributes.empty()) {
        idp.entity_attributes = EntityAttributes{.items = common.entity_attributes};
    }
    return idp;
}

// The content of the role `role` of the md:EntityDescriptor `root`, with the names and the
// forms of the descriptor. The elements of md:Extensions with no type are those whose names
// are in `extension_names`. It refuses nothing: a value that does not have its form is not
// in the result. metadata.describe (SPECIFICATION.md, section 9.8) and the JSON file of a
// published entity (section 13.5.9) use it.
static SamlDescriptor describe_descriptor(xml::Node root, const RoleDescriptor &role,
                                          const std::vector<ExtensionName> &extension_names,
                                          const ValuePrefixCoverage &coverage) {
    xml::Node role_element = expect_role_element(root, role.role);
    // The first md:Extensions of each level: the schema permits one. No md:Extensions is
    // correct: MISSING has no child.
    xml::Node entity_extensions = root.find_child(xml::MD.Extensions).value_or(xml::MISSING);
    xml::Node role_extensions = role_element.find_child(xml::MD.Extensions).value_or(xml::MISSING);
    std::vector<std::string> name_id_formats;
    for (xml::Node child : role_element.children(xml::MD.NameIDFormat)) {
        std::optional<std::string> format = uri_value(own_trimmed_text(child));
        if (format.has_value()) {
            add_unique(name_id_formats, format.value(), 16);
        }
    }
    std::vector<Contact> contacts;
    for (xml::Node child : root.children(xml::MD.ContactPerson)) {
        std::optional<Contact> contact = describe_contact(child);
        if (contact.has_value() && contacts.size() < 32) {
            contacts.push_back(contact.value());
        }
    }
    std::vector<DescriptorAttribute> entity_attributes;
    std::optional<xml::Node> attributes =
        entity_extensions.find_child(xml::MDATTR.EntityAttributes);
    if (attributes.has_value()) {
        entity_attributes = describe_entity_attributes(attributes.value(), coverage);
    }
    DescribedCommon common = {
        .entity_id = role.entity_id,
        .single_logout_services = describe_single_logout_services(role),
        .name_id_formats = name_id_formats,
        .ui_info = role_extensions.find_child(xml::MDUI.UIInfo).and_then(describe_ui_info),
        .role_extensions = selected_extensions(role_extensions, extension_names),
        // The first md:Organization: the schema permits one.
        .organization = root.find_child(xml::MD.Organization).and_then(describe_organization),
        .contacts = contacts,
        .registration = entity_extensions.find_child(xml::MDRPI.RegistrationInfo)
                            .and_then(describe_registration),
        .entity_attributes = entity_attributes,
        .algorithm_support = describe_algorithm_support(entity_extensions),
        .entity_extensions = selected_extensions(entity_extensions, extension_names),
    };
    SamlDescriptor descriptor;
    // The compiler stops if a role has no `case` here.
    switch (role.role) {
    case Role::SP:
        descriptor.form = describe_sp(common, role, role_element, coverage);
        break;
    case Role::IDP:
        descriptor.form = describe_idp(common, role, role_element, coverage);
        break;
    }
    return descriptor;
}

MetadataDescription metadata_description(const PeerDocument &peer,
                                         const std::vector<ExtensionName> &extension_names) {
    xml::Node root = xml::root_of(peer.document.get());
    MetadataDescription result = {
        .metadata =
            {
                .path = peer.metadata.path,
                .valid_until = peer.metadata.valid_until,
                .age_seconds = peer.metadata.age_seconds,
            },
        .conforms_to = profiles::peer_metadata_conformance(root, peer.metadata.role),
        .descriptor = describe_descriptor(root, peer.metadata.role, extension_names,
                                          peer.value_prefix_coverage),
    };
    return result;
}

// ---- The JSON file of a published entity ----

// True if the endpoint list of the model for the kind `kind` has the binding `binding`:
// HTTP-POST for an assertion consumer service, HTTP-POST and HTTP-Redirect for the other
// kinds. `binding` is nothing for a binding that the process does not use.
static bool model_has_binding(EndpointKind kind, std::optional<Binding> binding) {
    // The compiler stops if a kind has no `case` here.
    switch (kind) {
    case EndpointKind::ASSERTION_CONSUMER_SERVICE:
        return binding == Binding::POST;
    case EndpointKind::SINGLE_SIGN_ON_SERVICE:
    case EndpointKind::SINGLE_LOGOUT_SERVICE:
        return binding.has_value();
    }
    return false;
}

// Adds to `endpoints` each child of `role_element` with the name `name` whose binding the
// endpoint list of the model for the kind `kind` does not have: 64 endpoints at most in
// `endpoints`. An endpoint whose Binding is not a URI, or whose Location is not an http or
// https URL, is not added.
static void add_other_endpoints(xml::Node role_element, const xml::Name &name, EndpointKind kind,
                                std::vector<OtherEndpoint> &endpoints) {
    for (xml::Node element : role_element.children(name)) {
        std::optional<std::string_view> binding = element.attr("Binding").transform(trim);
        if (!binding.has_value() || model_has_binding(kind, binding.and_then(binding_from_uri))) {
            continue;
        }
        std::optional<std::string> binding_uri = uri_value(binding.value());
        std::optional<std::string> location =
            element.attr("Location").transform(trim).and_then(http_url_value);
        if (!binding_uri.has_value() || !location.has_value() || endpoints.size() >= 64) {
            continue;
        }
        endpoints.push_back(
            {.kind = kind, .binding_uri = binding_uri.value(), .location = location.value()});
    }
}

// One SAML 2.0 role of a published entity: the content of metadata.describe for the role,
// with no element of md:Extensions with no type, and the endpoints of other bindings.
static PublishedRole published_role(xml::Node root, Role role) {
    // check_metadata_document accepted each role of the document with read_role_descriptor
    // before: so it refuses nothing here.
    RoleDescriptor read = read_role_descriptor(root, role);
    // The facts of a published entity are not a metadata.trust read: the publisher made this
    // file, and its caller trusts the publication. The value prefixes stay unrestricted.
    PublishedRole result = {
        .descriptor = describe_descriptor(root, read, {}, ValuePrefixCoverage::unrestricted()),
        .conforms_to = profiles::peer_metadata_conformance(root, read)};
    xml::Node role_element = expect_role_element(root, role);
    // The compiler stops if a role has no `case` here.
    switch (role) {
    case Role::SP:
        add_other_endpoints(role_element, xml::MD.AssertionConsumerService,
                            EndpointKind::ASSERTION_CONSUMER_SERVICE, result.other_endpoints);
        break;
    case Role::IDP:
        add_other_endpoints(role_element, xml::MD.SingleSignOnService,
                            EndpointKind::SINGLE_SIGN_ON_SERVICE, result.other_endpoints);
        break;
    }
    add_other_endpoints(role_element, xml::MD.SingleLogoutService,
                        EndpointKind::SINGLE_LOGOUT_SERVICE, result.other_endpoints);
    return result;
}

EntityFacts entity_facts(xml::Node root, const std::string &entity_id) {
    std::string in_document =
        root.attr("entityID").transform(trim).transform(copy_text).value_or("");
    if (root.name() != xml::MD.EntityDescriptor || in_document != entity_id || entity_id.empty() ||
        entity_id.size() > MAX_ENTITY_ID_BYTES) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::ENTITY_ID,
            .message = "the document is not the descriptor of the entity",
        };
    }
    bool idp = !saml2_role_elements(root, xml::MD.IDPSSODescriptor).empty();
    bool sp = !saml2_role_elements(root, xml::MD.SPSSODescriptor).empty();
    if (idp && sp) {
        return {.roles = EntityIdpAndSp{.idp = published_role(root, Role::IDP),
                                        .sp = published_role(root, Role::SP)}};
    }
    if (idp) {
        return {.roles = EntityIdpOnly{.idp = published_role(root, Role::IDP)}};
    }
    if (sp) {
        return {.roles = EntitySpOnly{.sp = published_role(root, Role::SP)}};
    }
    throw Refusal{
        .reason = ErrorReason::MALFORMED,
        .detail = ErrorDetail::NO_ROLE,
        .message = "the document has no SAML 2.0 role descriptor",
    };
}
