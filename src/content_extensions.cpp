// The extension elements with no type of md:Extensions, in the description of a metadata
// document.
#include "content_extensions.hpp"

#include <cstdint>
#include <string>

#include "descriptor_forms.hpp"
#include "xml/parts.hpp"

// The limits of extension elements: SPECIFICATION.md, section 13.1.4.
static const int64_t MAX_EXTENSION_LEVELS = 4;
static const size_t MAX_EXTENSION_CHILDREN = 32;
static const size_t MAX_EXTENSION_ATTRIBUTES = 16;
static const size_t MAX_EXTENSION_ELEMENTS = 256;

// ---- Extension elements ----

// True if the name of the element is one of `names`.
static bool is_selected(const xml::Name &name, const std::vector<ExtensionName> &names) {
    for (const ExtensionName &item : names) {
        if (item.namespace_uri == name.namespace_uri && item.name == name.local_name) {
            return true;
        }
    }
    return false;
}

// The parts of an element of md:Extensions with no type that each level of the extension
// element of the model has (SPECIFICATION.md, section 13.1.4): the name, the attributes,
// and the content.
struct DescribedExtension {
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    // The child elements whose names are in `names`.
    std::vector<xml::Node> elements;
    // True if the element has child elements: an element whose child elements are all
    // left out has no content.
    bool has_elements = false;
    std::string text;
};

// The parts of an element of md:Extensions with no type at `level` (1 to 4). `count` is
// the number of elements of the list in all its levels: 256 at most. Nothing if the element
// does not have the form: a namespace that the model reserves, text and child elements
// together, a level over 4. An attribute that does not have its form is not in the result.
static std::optional<DescribedExtension>
describe_extension_parts(xml::Node element, const std::vector<ExtensionName> &names, int64_t level,
                         size_t &count) {
    xml::Name name = element.name();
    bool correct_name = is_xml_text_within(name.namespace_uri, 2048) &&
                        is_uri(name.namespace_uri) && !is_reserved_namespace(name.namespace_uri) &&
                        is_xml_text_within(name.local_name, 256) &&
                        is_extension_name(name.local_name);
    if (!correct_name || level > MAX_EXTENSION_LEVELS || count >= MAX_EXTENSION_ELEMENTS) {
        return std::nullopt;
    }
    xml::ElementParts parts = xml::element_parts(element);
    if (parts.processing_instruction || parts.other_node) {
        return std::nullopt;
    }
    if (!parts.elements.empty() && !trim(parts.text).empty()) {
        return std::nullopt;
    }
    count = count + 1;
    if (parts.elements.empty() && !parts.text.empty() &&
        (!is_xml_text_within(parts.text, 4096) || !is_extension_value(parts.text))) {
        return std::nullopt;
    }
    DescribedExtension result = {
        .namespace_uri = {.text = std::string(name.namespace_uri)},
        .name = {.text = std::string(name.local_name)},
        .has_elements = !parts.elements.empty(),
    };
    ExtensionAttributes attributes;
    for (const xml::AttributeItem &attribute : parts.attributes) {
        std::string member(attribute.name.local_name);
        if (!attribute.name.namespace_uri.empty()) {
            member = "{" + std::string(attribute.name.namespace_uri) + "}" + member;
        }
        bool correct = is_xml_text_within(member, 2400) && is_extension_attribute_name(member) &&
                       is_xml_text_within(attribute.value, 4096) &&
                       is_extension_value(attribute.value);
        if (correct && attributes.size() < MAX_EXTENSION_ATTRIBUTES) {
            attributes[member] = {.text = attribute.value};
        }
    }
    if (!attributes.empty()) {
        result.attributes = attributes;
    }
    for (xml::Node child : parts.elements) {
        if (is_selected(child.name(), names)) {
            result.elements.push_back(child);
        }
    }
    if (parts.elements.empty()) {
        result.text = parts.text;
    }
    return result;
}

// One function for each level of the extension element of the model: the schema has four
// levels. The function of a level gives nothing if the element does not have the form, and
// leaves out each child element that does not have the form: 32 child elements at most.
static std::optional<ExtensionElement4>
describe_extension_element_4(xml::Node element, const std::vector<ExtensionName> &names,
                             size_t &count) {
    std::optional<DescribedExtension> parts = describe_extension_parts(element, names, 4, count);
    if (!parts.has_value()) {
        return std::nullopt;
    }
    // A child element would be a level over 4: it is left out.
    if (parts.value().has_elements || parts.value().text.empty()) {
        return ExtensionLeafEmpty{
            .namespace_uri = parts.value().namespace_uri,
            .name = parts.value().name,
            .attributes = parts.value().attributes,
        };
    }
    return ExtensionLeafText{
        .namespace_uri = parts.value().namespace_uri,
        .name = parts.value().name,
        .attributes = parts.value().attributes,
        .text = {.text = parts.value().text},
    };
}

static std::optional<ExtensionElement3>
describe_extension_element_3(xml::Node element, const std::vector<ExtensionName> &names,
                             size_t &count) {
    std::optional<DescribedExtension> parts = describe_extension_parts(element, names, 3, count);
    if (!parts.has_value()) {
        return std::nullopt;
    }
    const DescribedExtension &value = parts.value();
    ExtensionElements3 parent = {
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
    };
    for (xml::Node child : value.elements) {
        if (parent.elements.items.size() >= MAX_EXTENSION_CHILDREN) {
            continue;
        }
        std::optional<ExtensionElement4> item = describe_extension_element_4(child, names, count);
        if (item.has_value()) {
            parent.elements.items.push_back(item.value());
        }
    }
    if (!parent.elements.items.empty()) {
        return parent;
    }
    if (value.has_elements || value.text.empty()) {
        return ExtensionEmpty{
            .namespace_uri = value.namespace_uri,
            .name = value.name,
            .attributes = value.attributes,
        };
    }
    return ExtensionText{
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
        .text = {.text = value.text},
    };
}

static std::optional<ExtensionElement2>
describe_extension_element_2(xml::Node element, const std::vector<ExtensionName> &names,
                             size_t &count) {
    std::optional<DescribedExtension> parts = describe_extension_parts(element, names, 2, count);
    if (!parts.has_value()) {
        return std::nullopt;
    }
    const DescribedExtension &value = parts.value();
    ExtensionElements2 parent = {
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
    };
    for (xml::Node child : value.elements) {
        if (parent.elements.items.size() >= MAX_EXTENSION_CHILDREN) {
            continue;
        }
        std::optional<ExtensionElement3> item = describe_extension_element_3(child, names, count);
        if (item.has_value()) {
            parent.elements.items.push_back(item.value());
        }
    }
    if (!parent.elements.items.empty()) {
        return parent;
    }
    if (value.has_elements || value.text.empty()) {
        return ExtensionEmpty{
            .namespace_uri = value.namespace_uri,
            .name = value.name,
            .attributes = value.attributes,
        };
    }
    return ExtensionText{
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
        .text = {.text = value.text},
    };
}

static std::optional<ExtensionElement1>
describe_extension_element_1(xml::Node element, const std::vector<ExtensionName> &names,
                             size_t &count) {
    std::optional<DescribedExtension> parts = describe_extension_parts(element, names, 1, count);
    if (!parts.has_value()) {
        return std::nullopt;
    }
    const DescribedExtension &value = parts.value();
    ExtensionElements1 parent = {
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
    };
    for (xml::Node child : value.elements) {
        if (parent.elements.items.size() >= MAX_EXTENSION_CHILDREN) {
            continue;
        }
        std::optional<ExtensionElement2> item = describe_extension_element_2(child, names, count);
        if (item.has_value()) {
            parent.elements.items.push_back(item.value());
        }
    }
    if (!parent.elements.items.empty()) {
        return parent;
    }
    if (value.has_elements || value.text.empty()) {
        return ExtensionEmpty{
            .namespace_uri = value.namespace_uri,
            .name = value.name,
            .attributes = value.attributes,
        };
    }
    return ExtensionText{
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
        .text = {.text = value.text},
    };
}

std::optional<ExtensionList1> selected_extensions(xml::Node extensions,
                                                  const std::vector<ExtensionName> &names) {
    ExtensionList1 elements;
    size_t count = 0;
    for (xml::Node child : extensions.children()) {
        if (!is_selected(child.name(), names) || elements.items.size() >= MAX_EXTENSION_CHILDREN) {
            continue;
        }
        std::optional<ExtensionElement1> element =
            describe_extension_element_1(child, names, count);
        if (element.has_value()) {
            elements.items.push_back(element.value());
        }
    }
    if (elements.items.empty()) {
        return std::nullopt;
    }
    return elements;
}
