#include "parts.hpp"

#include "../handles.hpp"

namespace xml {

ElementParts element_parts(Node element) {
    ElementParts parts;
    if (element.raw == nullptr) {
        return parts;
    }
    for (xmlAttr *attribute = element.raw->properties; attribute != nullptr;
         attribute = attribute->next) {
        Name name = {.local_name = reinterpret_cast<const char *>(attribute->name)};
        if (attribute->ns != nullptr) {
            name.namespace_uri = reinterpret_cast<const char *>(attribute->ns->href);
        }
        XmlText value(xmlNodeGetContent(reinterpret_cast<xmlNode *>(attribute)));
        std::string text;
        if (value != nullptr) {
            text = reinterpret_cast<const char *>(value.get());
        }
        parts.attributes.push_back({.name = name, .value = text});
    }
    for (xmlNode *child = element.raw->children; child != nullptr; child = child->next) {
        switch (child->type) {
        case XML_ELEMENT_NODE:
            parts.elements.push_back(Node(child));
            break;
        case XML_TEXT_NODE:
        case XML_CDATA_SECTION_NODE:
            if (child->content != nullptr) {
                parts.text += reinterpret_cast<const char *>(child->content);
            }
            break;
        case XML_COMMENT_NODE:
            break;
        case XML_PI_NODE:
            parts.processing_instruction = true;
            break;
        default:
            parts.other_node = true;
            break;
        }
    }
    return parts;
}

std::optional<std::string> prefix_namespace(Node element, std::string_view prefix) {
    if (element.raw == nullptr) {
        return std::nullopt;
    }
    std::string name(prefix);
    const xmlChar *wanted = nullptr;
    if (!name.empty()) {
        wanted = BAD_CAST name.c_str();
    }
    xmlNs *found = xmlSearchNs(element.raw->doc, element.raw, wanted);
    if (found == nullptr || found->href == nullptr) {
        return std::nullopt;
    }
    return std::string(reinterpret_cast<const char *>(found->href));
}

} // namespace xml
