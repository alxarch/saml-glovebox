// The parts of the strict reader of the descriptor that each of its files uses: the marks
// on the attributes of an element, the text values, the order of the children, and
// saml:Attribute.
#include "descriptor_read_parts.hpp"

#include "descriptor.hpp"
#include "text.hpp"

// The namespaces that the model has types for, or that are kept: an element of one of them
// is never an extension element (descriptor-XML-10).
static const std::vector<std::string_view> RESERVED_NAMESPACES = {
    "urn:oasis:names:tc:SAML:2.0:metadata",
    "urn:oasis:names:tc:SAML:2.0:assertion",
    "urn:oasis:names:tc:SAML:2.0:protocol",
    "http://www.w3.org/2000/09/xmldsig#",
    "http://www.w3.org/2009/xmldsig11#",
    "http://www.w3.org/2007/05/xmldsig-more#",
    "http://www.w3.org/2001/04/xmlenc#",
    "http://www.w3.org/2009/xmlenc11#",
    "urn:oasis:names:tc:SAML:metadata:algsupport",
    "urn:oasis:names:tc:SAML:metadata:ui",
    "urn:oasis:names:tc:SAML:metadata:attribute",
    "urn:oasis:names:tc:SAML:metadata:rpi",
    "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol",
    "urn:oasis:names:tc:SAML:profiles:SSO:request-init",
    "urn:mace:shibboleth:metadata:1.0",
    "http://eidas.europa.eu/saml-extensions",
    "http://refeds.org/metadata",
    "http://www.w3.org/2001/XMLSchema-instance",
    "http://www.w3.org/2001/XMLSchema",
    "http://www.w3.org/XML/1998/namespace",
    "http://www.w3.org/2000/xmlns/",
};

// ---- Errors ----

DescriptorError xml_error(const std::string &number, const std::string &message) {
    return DescriptorError{{.code = "descriptor-XML-" + number, .pointer = "", .message = message}};
}

std::string name_text(const xml::Name &name) {
    if (name.namespace_uri.empty()) {
        return std::string(name.local_name);
    }
    return "{" + std::string(name.namespace_uri) + "}" + std::string(name.local_name);
}

bool is_reserved(std::string_view uri) {
    for (std::string_view reserved : RESERVED_NAMESPACES) {
        if (uri == reserved) {
            return true;
        }
    }
    return false;
}

// ---- The parts of one element ----

Marked marked_parts(xml::Node element) {
    Marked marked = {
        .element = element,
        .parts = xml::element_parts(element),
        .where = name_text(element.name()),
    };
    marked.used.assign(marked.parts.attributes.size(), false);
    if (marked.parts.processing_instruction) {
        throw xml_error("14", "the element " + marked.where + " has a processing instruction");
    }
    if (marked.parts.other_node) {
        throw xml_error("01", "the element " + marked.where +
                                  " has a node that is not an "
                                  "element or text");
    }
    return marked;
}

std::optional<std::string> take(Marked &marked, const xml::Name &name) {
    for (size_t i = 0; i < marked.parts.attributes.size(); i++) {
        if (marked.parts.attributes[i].name == name) {
            marked.used[i] = true;
            return marked.parts.attributes[i].value;
        }
    }
    return std::nullopt;
}

std::string take_necessary(Marked &marked, const xml::Name &name) {
    std::optional<std::string> value = take(marked, name);
    if (!value.has_value()) {
        throw xml_error("16",
                        "the element " + marked.where + " has no attribute " + name_text(name));
    }
    return value.value();
}

void expect_all_taken(const Marked &marked) {
    for (size_t i = 0; i < marked.parts.attributes.size(); i++) {
        if (marked.used[i]) {
            continue;
        }
        const xml::Name &name = marked.parts.attributes[i].name;
        if (name.namespace_uri == xml::NS_XML) {
            throw xml_error("08", "the element " + marked.where + " has the attribute xml:" +
                                      std::string(name.local_name) + ", which it cannot have");
        }
        throw xml_error("01", "the element " + marked.where + " has the attribute " +
                                  name_text(name) + ", which the descriptor cannot hold");
    }
}

bool is_white_space_only(std::string_view text) {
    return trim(text).empty();
}

void expect_no_text(const Marked &marked) {
    if (!is_white_space_only(marked.parts.text)) {
        throw xml_error("01", "the element " + marked.where +
                                  " has text, which the descriptor "
                                  "cannot hold");
    }
}

std::string only_text(const Marked &marked) {
    if (!marked.parts.elements.empty()) {
        throw xml_error("01", "the element " + marked.where +
                                  " has a child element, which the "
                                  "descriptor cannot hold");
    }
    return marked.parts.text;
}

std::string exact_text(const std::string &text, const std::string &where) {
    if (text.empty()) {
        throw xml_error("06", "the text of " + where + " is empty");
    }
    if (trim(text).size() != text.size()) {
        throw xml_error("06", "the text of " + where + " has white space at its start or end");
    }
    return text;
}

std::string collapsed_text(const std::string &text, const std::string &where) {
    std::string value(trim(text));
    if (value.empty()) {
        throw xml_error("06", "the value of " + where + " is empty");
    }
    return value;
}

bool read_boolean(const std::string &text, const std::string &where) {
    std::string_view value = trim(text);
    if (value == "true" || value == "1") {
        return true;
    }
    if (value == "false" || value == "0") {
        return false;
    }
    throw xml_error("07", "the value of " + where + " is not true, false, 1 or 0");
}

int64_t read_number(const std::string &text, const std::string &where) {
    std::string value(trim(text));
    bool digits = !value.empty() && value.find_first_not_of("0123456789") == std::string::npos;
    if (!digits || (value.size() > 1 && value[0] == '0')) {
        throw xml_error("07", "the value of " + where + " is not a number");
    }
    if (value.size() > 9) {
        throw xml_error("16", "the value of " + where + " is out of range");
    }
    return std::stoll(value);
}

std::string take_lang(Marked &marked) {
    std::optional<std::string> lang = take(marked, xml::XML.lang);
    if (!lang.has_value() || lang.value().empty()) {
        throw xml_error("08", "the element " + marked.where + " has no xml:lang");
    }
    return lang.value();
}

bool next_is(const Children &children, const xml::Name &name) {
    return children.next < children.elements.size() &&
           children.elements[children.next].name() == name;
}

xml::Node take_child(Children &children) {
    xml::Node child = children.elements[children.next];
    children.next = children.next + 1;
    return child;
}

void expect_all_children_taken(const Children &children, const std::string &where) {
    if (children.next < children.elements.size()) {
        throw xml_error("01", "the element " + where + " has the child " +
                                  name_text(children.elements[children.next].name()) +
                                  ", which the descriptor cannot hold at its place");
    }
}

std::string plain_text_element(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    return only_text(marked);
}

// ---- The shapes ----

LocalizedText localized_text(xml::Node element) {
    Marked marked = marked_parts(element);
    std::string lang = take_lang(marked);
    expect_all_taken(marked);
    return {.lang = {.text = lang}, .text = {.text = exact_text(only_text(marked), marked.where)}};
}

LocalizedUrl localized_url(xml::Node element) {
    Marked marked = marked_parts(element);
    std::string lang = take_lang(marked);
    expect_all_taken(marked);
    return {.lang = {.text = lang},
            .url = {.text = collapsed_text(only_text(marked), marked.where)}};
}

static DescriptorAttributeValue attribute_value(xml::Node element) {
    Marked marked = marked_parts(element);
    if (!marked.parts.elements.empty()) {
        throw xml_error("15", "a saml:AttributeValue has a child element");
    }
    if (take(marked, xml::XSI.nil).has_value()) {
        throw xml_error("15", "a saml:AttributeValue has xsi:nil");
    }
    std::optional<std::string> type = take(marked, xml::XSI.type);
    expect_all_taken(marked);
    std::string text = marked.parts.text;
    if (trim(text).size() != text.size()) {
        throw xml_error("06", "the text of a saml:AttributeValue has white space at its start "
                              "or end");
    }
    if (!type.has_value()) {
        return TextValue{.text = {.text = text}};
    }
    std::string qname(trim(type.value()));
    size_t colon = qname.find(':');
    std::string prefix;
    std::string local = qname;
    if (colon != std::string::npos) {
        prefix = qname.substr(0, colon);
        local = qname.substr(colon + 1);
    }
    std::optional<std::string> uri = xml::prefix_namespace(element, prefix);
    std::optional<XsiType> xsi_type = xsi_type_from_name(local);
    if (uri != xml::NS_XS || !xsi_type.has_value()) {
        throw xml_error("15", "a saml:AttributeValue has an xsi:type that the descriptor does "
                              "not have");
    }
    return TypedTextValue{
        .xsi_type = {.namespace_uri = XsiNamespace::XML_SCHEMA, .name = xsi_type.value()},
        .text = {.text = text},
    };
}

std::optional<std::string> take_uri(Marked &marked, const xml::Name &name) {
    std::optional<std::string> value = take(marked, name);
    if (!value.has_value()) {
        return std::nullopt;
    }
    return collapsed_text(value.value(), marked.where + " " + name_text(name));
}

// A value of an xs:string attribute that the element can have.
static std::optional<std::string> take_string(Marked &marked, const xml::Name &name) {
    std::optional<std::string> value = take(marked, name);
    if (!value.has_value()) {
        return std::nullopt;
    }
    return exact_text(value.value(), marked.where + " " + name_text(name));
}

static std::vector<DescriptorAttributeValue> attribute_values(const Marked &marked) {
    std::vector<DescriptorAttributeValue> values;
    for (xml::Node child : marked.parts.elements) {
        if (child.name() != xml::SAML.AttributeValue) {
            throw xml_error("01", "the element " + marked.where + " has the child " +
                                      name_text(child.name()) +
                                      ", which the descriptor cannot hold");
        }
        values.push_back(attribute_value(child));
    }
    return values;
}

DescriptorAttribute read_attribute(xml::Node element) {
    Marked marked = marked_parts(element);
    DescriptorAttribute result = {
        .name = {.text =
                     exact_text(take_necessary(marked, {"Name"}), "the Name of saml:Attribute")},
    };
    std::optional<std::string> name_format = take_uri(marked, {"NameFormat"});
    if (name_format.has_value()) {
        result.name_format = Uri{.text = name_format.value()};
    }
    std::optional<std::string> friendly_name = take_string(marked, {"FriendlyName"});
    if (friendly_name.has_value()) {
        result.friendly_name = Text{.text = friendly_name.value()};
    }
    expect_all_taken(marked);
    expect_no_text(marked);
    result.values = {.items = attribute_values(marked)};
    return result;
}

AttributeDeclaration read_attribute_declaration(xml::Node element) {
    DescriptorAttribute attribute = read_attribute(element);
    AttributeDeclaration result = {
        .name = attribute.name,
        .name_format = attribute.name_format,
        .friendly_name = attribute.friendly_name,
    };
    if (!attribute.values.items.empty()) {
        result.values = attribute.values;
    }
    return result;
}

RequestedAttribute read_requested_attribute(xml::Node element) {
    Marked marked = marked_parts(element);
    RequestedAttribute result = {
        .name = {.text = exact_text(take_necessary(marked, {"Name"}),
                                    "the Name of md:RequestedAttribute")},
    };
    std::optional<std::string> name_format = take_uri(marked, {"NameFormat"});
    if (name_format.has_value()) {
        result.name_format = Uri{.text = name_format.value()};
    }
    std::optional<std::string> friendly_name = take_string(marked, {"FriendlyName"});
    if (friendly_name.has_value()) {
        result.friendly_name = Text{.text = friendly_name.value()};
    }
    std::optional<std::string> required = take(marked, {"isRequired"});
    if (required.has_value()) {
        result.is_required = read_boolean(required.value(), "isRequired");
    }
    expect_all_taken(marked);
    expect_no_text(marked);
    std::vector<DescriptorAttributeValue> values = attribute_values(marked);
    if (!values.empty()) {
        result.values = AttributeValues{.items = values};
    }
    return result;
}

std::optional<bool> take_is_default(Marked &marked) {
    std::optional<std::string> value = take(marked, {"isDefault"});
    if (!value.has_value()) {
        return std::nullopt;
    }
    return read_boolean(value.value(), "isDefault");
}
