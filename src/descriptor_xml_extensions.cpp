// The writer of the extension elements with no type: each one is content with names of the
// caller.
#include "descriptor_xml_parts.hpp"

#include <memory>

// An extension element as content with names of the caller, with its attributes and with
// no content. The writer gives each namespace a prefix "x" and a number; the schema refuses
// a value with such a prefix.
static CallerElement caller_element(const ExtensionNamespace &namespace_uri,
                                    const ExtensionLocalName &name,
                                    const std::optional<ExtensionAttributes> &attributes) {
    CallerElement result = {.namespace_uri = namespace_uri.text, .name = name.text};
    for (const std::pair<const std::string, ExtensionValue> &attribute :
         attributes.value_or(ExtensionAttributes{})) {
        const std::string &attribute_name = attribute.first;
        if (attribute_name.starts_with("{")) {
            size_t close = attribute_name.find('}');
            result.attributes.push_back({
                .namespace_uri = attribute_name.substr(1, close - 1),
                .name = attribute_name.substr(close + 1),
                .value = attribute.second.text,
            });
        } else {
            result.attributes.push_back({.name = attribute_name, .value = attribute.second.text});
        }
    }
    return result;
}

// An extension element with text.
static CallerElement caller_text_element(const ExtensionNamespace &namespace_uri,
                                         const ExtensionLocalName &name,
                                         const std::optional<ExtensionAttributes> &attributes,
                                         const ExtensionTextValue &text) {
    CallerElement result = caller_element(namespace_uri, name, attributes);
    result.children.push_back(CallerText{.text = text.text});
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
        for (const ExtensionElement4 &child : parent.elements.items) {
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
        for (const ExtensionElement3 &child : parent.elements.items) {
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
        for (const ExtensionElement2 &child : parent.elements.items) {
            result.children.push_back(
                std::make_shared<CallerElement>(extension_caller_element_2(child)));
        }
        return result;
    }
    }
}

void add_extensions(xml::Element &extensions, const std::optional<ExtensionList1> &elements) {
    for (const ExtensionElement1 &element : elements.value_or(ExtensionList1{}).items) {
        extensions.caller_content.push_back(
            std::make_shared<CallerElement>(extension_caller_element_1(element)));
    }
}
