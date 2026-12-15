// The strict reader of md:Extensions of the role descriptor: mdui, shibmd, idpdisc, eIDAS,
// and the extension elements with no type.
#include "descriptor_read_parts.hpp"

#include "descriptor.hpp"
#include "descriptor_forms.hpp"
#include "text.hpp"

static const char DISCOVERY_BINDING[] =
    "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol";

// The limits of extension elements: SPECIFICATION.md, section 13.1.4.
static const int64_t MAX_EXTENSION_LEVELS = 4;
static const size_t MAX_EXTENSION_CHILDREN = 32;
static const size_t MAX_EXTENSION_ATTRIBUTES = 16;
static const size_t MAX_EXTENSION_VALUE_CHARACTERS = 4096;
static const size_t MAX_EXTENSION_NAMESPACE_CHARACTERS = 2048;
static const size_t MAX_EXTENSION_NAME_CHARACTERS = 256;
static const size_t MAX_EXTENSION_ELEMENTS = 256;

// The characters of UTF-8 text: the code points, not the bytes.
static size_t character_count(std::string_view text) {
    size_t count = 0;
    for (char character : text) {
        if ((static_cast<uint8_t>(character) & 0xC0) != 0x80) {
            count = count + 1;
        }
    }
    return count;
}

// ---- Extension elements ----

// Throws descriptor-XML-12 if a value has the form of a QName with a prefix that is in
// scope at the element: the JSON has no prefixes, so it cannot hold such a value.
static void expect_no_qname(xml::Node element, const std::string &value) {
    std::optional<std::string_view> prefix = qname_prefix(value);
    if (!prefix.has_value()) {
        return;
    }
    if (xml::prefix_namespace(element, prefix.value()).has_value()) {
        throw xml_error("12", "a value of an extension element has the form of a QName with "
                              "the prefix " +
                                  std::string(prefix.value()));
    }
}

static void expect_extension_value(xml::Node element, const std::string &value) {
    if (character_count(value) > MAX_EXTENSION_VALUE_CHARACTERS) {
        throw xml_error("13", "a value of an extension element is more than 4096 characters");
    }
    expect_no_qname(element, value);
}

// The parts of an extension element that each level has: the name, the attributes, and
// the content (child elements, or text).
struct ExtensionParts {
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    std::vector<xml::Node> elements;
    std::string text;
};

// The parts of an extension element at `level` (1 to 4). `count` is the number of elements
// of the list in all its levels.
static ExtensionParts read_extension_parts(xml::Node element, int64_t level, size_t &count) {
    count = count + 1;
    if (level > MAX_EXTENSION_LEVELS || count > MAX_EXTENSION_ELEMENTS) {
        throw xml_error("13", "an extension is more than 4 levels or 256 elements");
    }
    xml::Name name = element.name();
    if (name.namespace_uri.empty()) {
        throw xml_error("01", "an extension element has no namespace");
    }
    if (is_reserved_namespace(name.namespace_uri)) {
        throw xml_error("10", "the element " + name_text(name) +
                                  " is in a namespace that the descriptor reserves");
    }
    if (character_count(name.namespace_uri) > MAX_EXTENSION_NAMESPACE_CHARACTERS ||
        character_count(name.local_name) > MAX_EXTENSION_NAME_CHARACTERS) {
        throw xml_error("13", "the name of an extension element is too long");
    }
    Marked marked = marked_parts(element);
    ExtensionParts result = {
        .namespace_uri = {.text = std::string(name.namespace_uri)},
        .name = {.text = std::string(name.local_name)},
        .elements = marked.parts.elements,
    };
    if (marked.parts.attributes.size() > MAX_EXTENSION_ATTRIBUTES) {
        throw xml_error("13", "an extension element has more than 16 attributes");
    }
    ExtensionAttributes attributes;
    for (const xml::AttributeItem &attribute : marked.parts.attributes) {
        std::string member = std::string(attribute.name.local_name);
        if (attribute.name.namespace_uri == xml::NS_XML) {
            if (attribute.name.local_name != "lang") {
                throw xml_error("08", "an extension element has xml:" +
                                          std::string(attribute.name.local_name));
            }
            member = name_text(attribute.name);
        } else if (!attribute.name.namespace_uri.empty()) {
            if (is_reserved_namespace(attribute.name.namespace_uri)) {
                throw xml_error("10", "an extension element has an attribute of a namespace "
                                      "that the descriptor reserves");
            }
            member = name_text(attribute.name);
        }
        expect_extension_value(element, attribute.value);
        attributes[member] = {.text = attribute.value};
    }
    if (!attributes.empty()) {
        result.attributes = attributes;
    }
    if (!marked.parts.elements.empty()) {
        if (!is_white_space_only(marked.parts.text)) {
            throw xml_error("11", "an extension element has text and child elements together");
        }
        if (marked.parts.elements.size() > MAX_EXTENSION_CHILDREN) {
            throw xml_error("13", "an extension element has more than 32 child elements");
        }
    } else if (!marked.parts.text.empty()) {
        expect_extension_value(element, marked.parts.text);
        result.text = marked.parts.text;
    }
    return result;
}

// One function for each level of the extension element: the schema has four levels. A
// child element of the level 4 is refused (descriptor-XML-13).
static ExtensionElement4 read_extension_element_4(xml::Node element, size_t &count) {
    ExtensionParts parts = read_extension_parts(element, 4, count);
    if (!parts.elements.empty()) {
        read_extension_parts(parts.elements[0], 5, count);
    }
    if (!parts.text.empty()) {
        return ExtensionLeafText{
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
            .text = {.text = parts.text},
        };
    }
    return ExtensionLeafEmpty{
        .namespace_uri = parts.namespace_uri,
        .name = parts.name,
        .attributes = parts.attributes,
    };
}

static ExtensionElement3 read_extension_element_3(xml::Node element, size_t &count) {
    ExtensionParts parts = read_extension_parts(element, 3, count);
    if (!parts.elements.empty()) {
        ExtensionElements3 result = {
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
        };
        for (xml::Node child : parts.elements) {
            result.elements.items.push_back(read_extension_element_4(child, count));
        }
        return result;
    }
    if (!parts.text.empty()) {
        return ExtensionText{
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
            .text = {.text = parts.text},
        };
    }
    return ExtensionEmpty{
        .namespace_uri = parts.namespace_uri,
        .name = parts.name,
        .attributes = parts.attributes,
    };
}

static ExtensionElement2 read_extension_element_2(xml::Node element, size_t &count) {
    ExtensionParts parts = read_extension_parts(element, 2, count);
    if (!parts.elements.empty()) {
        ExtensionElements2 result = {
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
        };
        for (xml::Node child : parts.elements) {
            result.elements.items.push_back(read_extension_element_3(child, count));
        }
        return result;
    }
    if (!parts.text.empty()) {
        return ExtensionText{
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
            .text = {.text = parts.text},
        };
    }
    return ExtensionEmpty{
        .namespace_uri = parts.namespace_uri,
        .name = parts.name,
        .attributes = parts.attributes,
    };
}

ExtensionElement1 read_extension_element_1(xml::Node element, size_t &count) {
    ExtensionParts parts = read_extension_parts(element, 1, count);
    if (!parts.elements.empty()) {
        ExtensionElements1 result = {
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
        };
        for (xml::Node child : parts.elements) {
            result.elements.items.push_back(read_extension_element_2(child, count));
        }
        return result;
    }
    if (!parts.text.empty()) {
        return ExtensionText{
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
            .text = {.text = parts.text},
        };
    }
    return ExtensionEmpty{
        .namespace_uri = parts.namespace_uri,
        .name = parts.name,
        .attributes = parts.attributes,
    };
}

// ---- mdui ----

static Keywords read_keywords(xml::Node element) {
    Marked marked = marked_parts(element);
    Keywords keywords = {.lang = {.text = take_lang(marked)}};
    expect_all_taken(marked);
    for (const std::string &word : split_words(only_text(marked))) {
        std::string keyword;
        for (char character : word) {
            if (character == '+') {
                keyword += ' ';
            } else {
                keyword += character;
            }
        }
        keywords.words.items.push_back({.text = keyword});
    }
    if (keywords.words.items.empty()) {
        throw xml_error("06", "an mdui:Keywords has no keyword");
    }
    return keywords;
}

static Logo read_logo(xml::Node element) {
    Marked marked = marked_parts(element);
    Logo logo = {
        .width_pixels = {.number = read_number(take_necessary(marked, {"width"}), "width")},
        .height_pixels = {.number = read_number(take_necessary(marked, {"height"}), "height")},
    };
    std::optional<std::string> lang = take(marked, xml::XML.lang);
    if (lang == "") {
        throw xml_error("08", "an mdui:Logo has an empty xml:lang");
    }
    if (lang.has_value()) {
        logo.lang = Lang{.text = lang.value()};
    }
    expect_all_taken(marked);
    logo.url = {.text = collapsed_text(only_text(marked), marked.where)};
    return logo;
}

static UiInfo read_ui_info(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    std::vector<LocalizedText> display_names;
    std::vector<LocalizedText> descriptions;
    std::vector<Keywords> keywords;
    std::vector<Logo> logos;
    std::vector<LocalizedUrl> information_urls;
    std::vector<LocalizedUrl> privacy_statement_urls;
    for (xml::Node child : marked.parts.elements) {
        xml::Name name = child.name();
        if (name == xml::MDUI.DisplayName) {
            display_names.push_back(localized_text(child));
        } else if (name == xml::MDUI.Description) {
            descriptions.push_back(localized_text(child));
        } else if (name == xml::MDUI.Keywords) {
            keywords.push_back(read_keywords(child));
        } else if (name == xml::MDUI.Logo) {
            logos.push_back(read_logo(child));
        } else if (name == xml::MDUI.InformationURL) {
            information_urls.push_back(localized_url(child));
        } else if (name == xml::MDUI.PrivacyStatementURL) {
            privacy_statement_urls.push_back(localized_url(child));
        } else if (is_reserved_namespace(name.namespace_uri)) {
            throw xml_error("10", "mdui:UIInfo has the element " + name_text(name) +
                                      ", which the descriptor has no type for");
        } else {
            throw xml_error("01", "mdui:UIInfo has the element " + name_text(name) +
                                      ", which the descriptor cannot hold");
        }
    }
    UiInfo info;
    if (!display_names.empty()) {
        info.display_names = LocalizedTexts{.items = display_names};
    }
    if (!descriptions.empty()) {
        info.descriptions = LocalizedTexts{.items = descriptions};
    }
    if (!keywords.empty()) {
        info.keywords = KeywordLists{.items = keywords};
    }
    if (!information_urls.empty()) {
        info.information_urls = LocalizedUrls{.items = information_urls};
    }
    if (!privacy_statement_urls.empty()) {
        info.privacy_statement_urls = LocalizedUrls{.items = privacy_statement_urls};
    }
    if (!logos.empty()) {
        info.logos = Logos{.items = logos};
    }
    return info;
}

static DiscoHints read_disco_hints(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    IpHints ip_hints;
    DomainHints domain_hints;
    GeolocationHints geolocation_hints;
    for (xml::Node child : marked.parts.elements) {
        xml::Name name = child.name();
        std::string where = name_text(name);
        if (name == xml::MDUI.IPHint) {
            ip_hints.items.push_back({.text = exact_text(plain_text_element(child), where)});
        } else if (name == xml::MDUI.DomainHint) {
            domain_hints.items.push_back({.text = exact_text(plain_text_element(child), where)});
        } else if (name == xml::MDUI.GeolocationHint) {
            geolocation_hints.items.push_back(
                {.text = collapsed_text(plain_text_element(child), where)});
        } else if (is_reserved_namespace(name.namespace_uri)) {
            throw xml_error("10", "mdui:DiscoHints has the element " + where +
                                      ", which the descriptor has no type for");
        } else {
            throw xml_error("01", "mdui:DiscoHints has the element " + where +
                                      ", which the descriptor cannot hold");
        }
    }
    DiscoHints hints;
    if (!ip_hints.items.empty()) {
        hints.ip_hints = ip_hints;
    }
    if (!domain_hints.items.empty()) {
        hints.domain_hints = domain_hints;
    }
    if (!geolocation_hints.items.empty()) {
        hints.geolocation_hints = geolocation_hints;
    }
    return hints;
}

// ---- md:Extensions of the role descriptor ----

RoleExtensions read_role_extensions(xml::Node element, Role role) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    if (marked.parts.elements.empty()) {
        throw xml_error("01", "md:Extensions of the role has no child element");
    }
    RoleExtensions result;
    size_t count = 0;
    for (xml::Node child : marked.parts.elements) {
        xml::Name name = child.name();
        std::string where = name_text(name);
        if (name == xml::MDUI.UIInfo && !result.ui_info.has_value()) {
            result.ui_info = read_ui_info(child);
        } else if (name == xml::MDUI.DiscoHints && role == Role::IDP &&
                   !result.disco_hints.has_value()) {
            result.disco_hints = read_disco_hints(child);
        } else if (name == xml::SHIBMD.Scope && role == Role::IDP) {
            Marked scope = marked_parts(child);
            std::optional<std::string> regexp = take(scope, {"regexp"});
            expect_all_taken(scope);
            std::string text = exact_text(only_text(scope), where);
            if (regexp.has_value() && read_boolean(regexp.value(), "regexp")) {
                result.scopes.push_back(RegexpScope{.pattern = {.text = text}});
            } else {
                result.scopes.push_back(LiteralScope{.value = {.text = text}});
            }
        } else if (name == xml::IDPDISC.DiscoveryResponse && role == Role::SP) {
            Marked response = marked_parts(child);
            std::string binding = collapsed_text(take_necessary(response, {"Binding"}), "Binding");
            if (binding != DISCOVERY_BINDING) {
                throw xml_error("04", "an idpdisc:DiscoveryResponse has the binding " + binding);
            }
            DiscoveryResponse endpoint = {
                .index = {.number = read_number(take_necessary(response, {"index"}), "index")},
                .location = {.text = collapsed_text(take_necessary(response, {"Location"}),
                                                    "Location")},
            };
            result.discovery_indexes.push_back(endpoint.index.number);
            result.discovery_defaults.push_back(take_is_default(response));
            expect_all_taken(response);
            expect_no_text(response);
            if (!response.parts.elements.empty()) {
                throw xml_error("01", "an idpdisc:DiscoveryResponse has a child element");
            }
            result.discovery_responses.push_back(endpoint);
        } else if (name == xml::EIDAS.NodeCountry && !result.node_country.has_value()) {
            result.node_country = exact_text(plain_text_element(child), where);
        } else if (is_reserved_namespace(name.namespace_uri)) {
            throw xml_error("10", "md:Extensions of the role has the element " + where +
                                      ", which the descriptor has no type for at that place");
        } else {
            result.elements.push_back(read_extension_element_1(child, count));
        }
    }
    return result;
}
