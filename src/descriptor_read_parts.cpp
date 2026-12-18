// The parts of the strict reader of the descriptor that each of its files uses: the marks
// on the attributes of an element, the text values, the order of the children, and
// saml:Attribute.
#include "descriptor_read_parts.hpp"

#include "descriptor.hpp"
#include "descriptor_forms.hpp"
#include "text.hpp"

namespace {
thread_local std::string current_path;
} // namespace

// ---- Errors ----

DescriptorError xml_error(const std::string &number, const std::string &message) {
    const std::string path = current_xml_path();
    DescriptorError error = {
        {.code = "descriptor-XML-" + number, .pointer = "", .message = message}};
    if (!path.empty()) {
        error.problem.xml_path = path;
    }
    return error;
}

std::string name_text(const xml::Name &name) {
    if (name.namespace_uri.empty()) {
        return std::string(name.local_name);
    }
    return "{" + std::string(name.namespace_uri) + "}" + std::string(name.local_name);
}

// The prefixes of the namespaces in the specifications, for display_name.
struct NamespacePrefix {
    std::string_view uri;
    std::string_view prefix;
};

static constexpr NamespacePrefix NAMESPACE_PREFIXES[] = {
    {.uri = xml::NS_SAML, .prefix = "saml"},     {.uri = xml::NS_SAMLP, .prefix = "samlp"},
    {.uri = xml::NS_METADATA, .prefix = "md"},   {.uri = xml::NS_DSIG, .prefix = "ds"},
    {.uri = xml::NS_DSIG11, .prefix = "dsig11"}, {.uri = xml::NS_XENC, .prefix = "xenc"},
    {.uri = xml::NS_XENC11, .prefix = "xenc11"}, {.uri = xml::NS_XSI, .prefix = "xsi"},
    {.uri = xml::NS_XML, .prefix = "xml"},       {.uri = xml::NS_SHIBMD, .prefix = "shibmd"},
    {.uri = xml::NS_EIDAS, .prefix = "eidas"},   {.uri = xml::NS_ALG, .prefix = "alg"},
    {.uri = xml::NS_MDRPI, .prefix = "mdrpi"},   {.uri = xml::NS_MDUI, .prefix = "mdui"},
    {.uri = xml::NS_MDATTR, .prefix = "mdattr"}, {.uri = xml::NS_IDPDISC, .prefix = "idpdisc"},
    {.uri = xml::NS_XS, .prefix = "xs"},
};

std::string display_name(const xml::Name &name) {
    if (name.namespace_uri.empty()) {
        return std::string(name.local_name);
    }
    for (const NamespacePrefix &entry : NAMESPACE_PREFIXES) {
        if (entry.uri == name.namespace_uri) {
            return std::string(entry.prefix) + ":" + std::string(name.local_name);
        }
    }
    return name_text(name);
}

XmlPath::XmlPath(xml::Node element) : previous(current_path) {
    std::vector<std::string> names;
    for (xml::Node node = element; node.exists(); node = node.parent()) {
        names.push_back(name_text(node.name()));
    }
    current_path.clear();
    for (std::vector<std::string>::reverse_iterator it = names.rbegin(); it != names.rend(); ++it) {
        current_path += "/";
        current_path += *it;
    }
}

XmlPath::~XmlPath() {
    current_path.swap(previous);
}

std::string current_xml_path() {
    return current_path;
}

// ---- The parts of one element ----

Marked marked_parts(xml::Node element) {
    Marked marked = {
        .element = element,
        .parts = xml::element_parts(element),
        .where = display_name(element.name()),
        .path = std::make_shared<XmlPath>(element),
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
                        "the element " + marked.where + " has no attribute " + display_name(name));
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
                                  display_name(name) + ", which the descriptor cannot hold");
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

// ---- The values of attributes and elements ----

// A text that the reader examines, and the name of its place for a message: an attribute
// and its element ("index of md:AssertionConsumerService"), or an element ("md:Company").
struct PlacedText {
    std::string text;
    std::string where;
};

static PlacedText necessary_attribute(Marked &marked, const xml::Name &name) {
    std::string text = take_necessary(marked, name);
    return {.text = text, .where = display_name(name) + " of " + marked.where};
}

static std::optional<PlacedText> optional_attribute(Marked &marked, const xml::Name &name) {
    std::optional<std::string> text = take(marked, name);
    if (!text.has_value()) {
        return std::nullopt;
    }
    return PlacedText{.text = text.value(), .where = display_name(name) + " of " + marked.where};
}

static PlacedText element_text(const Marked &marked) {
    return {.text = only_text(marked), .where = marked.where};
}

static std::string exact_value(const PlacedText &value) {
    if (value.text.empty()) {
        throw xml_error("06", "the text of " + value.where + " is empty");
    }
    if (trim(value.text).size() != value.text.size()) {
        throw xml_error("06",
                        "the text of " + value.where + " has white space at its start or end");
    }
    return value.text;
}

static std::string collapsed_value(const PlacedText &value) {
    std::string text(trim(value.text));
    if (text.empty()) {
        throw xml_error("06", "the value of " + value.where + " is empty");
    }
    return text;
}

static bool boolean_value(const PlacedText &value) {
    std::string_view text = trim(value.text);
    if (text == "true" || text == "1") {
        return true;
    }
    if (text == "false" || text == "0") {
        return false;
    }
    throw xml_error("07", "the value of " + value.where + " is not true, false, 1 or 0");
}

static int64_t number_value(const PlacedText &value) {
    std::string text(trim(value.text));
    bool digits = !text.empty() && text.find_first_not_of("0123456789") == std::string::npos;
    if (!digits || (text.size() > 1 && text[0] == '0')) {
        throw xml_error("07", "the value of " + value.where + " is not a number");
    }
    if (text.size() > 9) {
        throw xml_error("16", "the value of " + value.where + " is out of range");
    }
    return std::stoll(text);
}

static std::string time_value(const PlacedText &value) {
    std::string text(trim(value.text));
    std::string_view form = "0000-00-00T00:00:00Z";
    bool correct = text.size() == form.size();
    for (size_t i = 0; correct && i < form.size(); i++) {
        if (form[i] == '0') {
            correct = text[i] >= '0' && text[i] <= '9';
        } else {
            correct = text[i] == form[i];
        }
    }
    if (!correct) {
        throw xml_error("07", "the time of " + value.where +
                                  " does not have the form 2026-12-06T10:00:00Z");
    }
    return text;
}

std::string take_exact(Marked &marked, const xml::Name &name) {
    return exact_value(necessary_attribute(marked, name));
}

std::optional<std::string> take_optional_exact(Marked &marked, const xml::Name &name) {
    return optional_attribute(marked, name).transform(exact_value);
}

std::string take_collapsed(Marked &marked, const xml::Name &name) {
    return collapsed_value(necessary_attribute(marked, name));
}

std::optional<std::string> take_optional_collapsed(Marked &marked, const xml::Name &name) {
    return optional_attribute(marked, name).transform(collapsed_value);
}

int64_t take_number(Marked &marked, const xml::Name &name) {
    return number_value(necessary_attribute(marked, name));
}

std::optional<int64_t> take_optional_number(Marked &marked, const xml::Name &name) {
    return optional_attribute(marked, name).transform(number_value);
}

std::optional<bool> take_optional_boolean(Marked &marked, const xml::Name &name) {
    return optional_attribute(marked, name).transform(boolean_value);
}

std::optional<std::string> take_optional_time(Marked &marked, const xml::Name &name) {
    return optional_attribute(marked, name).transform(time_value);
}

std::string exact_text(const Marked &marked) {
    return exact_value(element_text(marked));
}

std::string collapsed_text(const Marked &marked) {
    return collapsed_value(element_text(marked));
}

std::string exact_element_text(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    return exact_text(marked);
}

std::string collapsed_element_text(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    return collapsed_text(marked);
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
                                  display_name(children.elements[children.next].name()) +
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
    return {.lang = {.text = lang}, .text = {.text = exact_text(marked)}};
}

LocalizedUrl localized_url(xml::Node element) {
    Marked marked = marked_parts(element);
    std::string lang = take_lang(marked);
    expect_all_taken(marked);
    return {.lang = {.text = lang}, .url = {.text = collapsed_text(marked)}};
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

static std::vector<DescriptorAttributeValue> attribute_values(const Marked &marked) {
    std::vector<DescriptorAttributeValue> values;
    for (xml::Node child : marked.parts.elements) {
        if (child.name() != xml::SAML.AttributeValue) {
            throw xml_error("01", "the element " + marked.where + " has the child " +
                                      display_name(child.name()) +
                                      ", which the descriptor cannot hold");
        }
        values.push_back(attribute_value(child));
    }
    return values;
}

DescriptorAttribute read_attribute(xml::Node element) {
    Marked marked = marked_parts(element);
    DescriptorAttribute result = {
        .name = {.text = take_exact(marked, {"Name"})},
    };
    std::optional<std::string> name_format = take_optional_collapsed(marked, {"NameFormat"});
    if (name_format.has_value()) {
        result.name_format = Uri{.text = name_format.value()};
    }
    std::optional<std::string> friendly_name = take_optional_exact(marked, {"FriendlyName"});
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
        .name = {.text = take_exact(marked, {"Name"})},
    };
    std::optional<std::string> name_format = take_optional_collapsed(marked, {"NameFormat"});
    if (name_format.has_value()) {
        result.name_format = Uri{.text = name_format.value()};
    }
    std::optional<std::string> friendly_name = take_optional_exact(marked, {"FriendlyName"});
    if (friendly_name.has_value()) {
        result.friendly_name = Text{.text = friendly_name.value()};
    }
    result.is_required = take_optional_boolean(marked, {"isRequired"}).value_or(false);
    expect_all_taken(marked);
    expect_no_text(marked);
    std::vector<DescriptorAttributeValue> values = attribute_values(marked);
    if (!values.empty()) {
        result.values = AttributeValues{.items = values};
    }
    return result;
}
