#include "writer.hpp"

#include <cstdint>

#include "../limits.hpp"
#include "../refusal.hpp"

namespace xml {

void check_xml_text(const NamedText &value) {
    for (char character : value.text) {
        uint8_t byte = static_cast<uint8_t>(character);
        if (byte < 0x20 && character != '\t' && character != '\n' && character != '\r') {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::XML_CHARACTER,
                .message =
                    "a value has a character that XML cannot have: " + std::string(value.what),
            };
        }
    }
}

// Adds text to an element. The text becomes a text node: `<` and `&` in it are written
// with an escape when the document is serialized.
static void add_text(xmlNode *element, const std::string &text) {
    check_xml_text({.text = text, .what = reinterpret_cast<const char *>(element->name)});
    xmlNode *node =
        xmlNewDocTextLen(element->doc, BAD_CAST text.data(), static_cast<int32_t>(text.size()));
    if (node == nullptr || xmlAddChild(element, node) == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::OUT_OF_MEMORY,
            .message = "no memory for the message",
        };
    }
}

// True if the text is a name that an XML element or attribute can have, with no colon.
// Only ASCII letters, digits, `_`, `-` and `.` are permitted, and the first character is a
// letter or `_`.
static bool is_xml_name(const std::string &name) {
    if (name.empty() || name.size() > 256) {
        return false;
    }
    for (size_t i = 0; i < name.size(); i++) {
        char character = name[i];
        bool letter =
            (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
        bool digit = character >= '0' && character <= '9';
        if (letter || character == '_') {
            continue;
        }
        if (i > 0 && (digit || character == '-' || character == '.')) {
            continue;
        }
        return false;
    }
    return true;
}

// The namespace declaration for a namespace URI that is in scope for the element. If there
// is none, the function adds one to the element, with a prefix that is not in use.
static xmlNs *namespace_for(xmlNode *element, const std::string &uri) {
    xmlNs *found = xmlSearchNsByHref(element->doc, element, BAD_CAST uri.c_str());
    if (found != nullptr && found->prefix != nullptr) {
        return found;
    }
    for (int32_t number = 1; number < 1000; number++) {
        std::string prefix = "x" + std::to_string(number);
        if (xmlSearchNs(element->doc, element, BAD_CAST prefix.c_str()) == nullptr) {
            xmlNs *made = xmlNewNs(element, BAD_CAST uri.c_str(), BAD_CAST prefix.c_str());
            if (made == nullptr) {
                throw Refusal{
                    .reason = ErrorReason::INTERNAL_ERROR,
                    .detail = ErrorDetail::OUT_OF_MEMORY,
                    .message = "no memory for the message",
                };
            }
            return made;
        }
    }
    throw Refusal{
        .reason = ErrorReason::INVALID_PARAMS,
        .detail = ErrorDetail::ELEMENT,
        .message = "an element has too many namespaces",
    };
}

// The text child of a caller element, or nullptr for an element child.
static const CallerText *caller_text(const CallerElementChild &child) {
    return std::get_if<CallerText>(&child);
}

// The element child of a caller element, or nullptr for a text child.
static const CallerElement *caller_element(const CallerElementChild &child) {
    const std::shared_ptr<CallerElement> *value =
        std::get_if<std::shared_ptr<CallerElement>>(&child);
    if (value == nullptr) {
        return nullptr;
    }
    return value->get();
}

// Adds each child of a caller element to `element`.
static void add_caller_children(xmlNode *element, const std::vector<CallerElementChild> &children,
                                const Limits &limits) {
    for (const CallerElementChild &child : children) {
        const CallerText *text = caller_text(child);
        if (text != nullptr) {
            add_text(element, text->text);
            continue;
        }
        add_element(element, *caller_element(child), limits);
    }
}

// Adds attributes with names that the caller gave to `element`.
static void add_caller_attributes(xmlNode *element, const std::vector<ElementAttribute> &attributes,
                                  const Limits &limits) {
    for (const ElementAttribute &attribute : attributes) {
        std::string attribute_uri = attribute.namespace_uri.value_or("");
        if (!is_xml_name(attribute.name) || attribute.name == "xmlns") {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::ELEMENT,
                .message = "the name of an attribute is not an XML name",
            };
        }
        check_xml_text({.text = attribute_uri, .what = "namespace"});
        if (attribute_uri == "http://www.w3.org/2000/xmlns/" ||
            static_cast<int64_t>(attribute_uri.size()) > limits.namespace_uri_bytes) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::ELEMENT,
                .message = "the namespace of an attribute is not permitted",
            };
        }
        check_xml_text({.text = attribute.value, .what = attribute.name});
        xmlNs *attribute_namespace = nullptr;
        if (!attribute_uri.empty()) {
            attribute_namespace = namespace_for(element, attribute_uri);
        }
        if (xmlNewNsProp(element, attribute_namespace, BAD_CAST attribute.name.c_str(),
                         BAD_CAST attribute.value.c_str()) == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::OUT_OF_MEMORY,
                .message = "no memory for the message",
            };
        }
    }
}

// The function calls itself for each level: the depth of the JSON of a request has a limit.
void add_element(xmlNode *parent, const CallerElement &value, const Limits &limits) {
    const std::string &name = value.name;
    const std::string &uri = value.namespace_uri;
    if (!is_xml_name(name)) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::ELEMENT,
            .message = "the name of an element is not an XML name",
        };
    }
    // A signature or encrypted data must come only from the process.
    if (uri == "http://www.w3.org/2000/xmlns/" ||
        static_cast<int64_t>(uri.size()) > limits.namespace_uri_bytes) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::ELEMENT,
            .message = "the namespace of an element is not permitted",
        };
    }
    if (uri == NS_DSIG || uri == NS_XENC || uri == NS_XENC11) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::ELEMENT,
            .message = "an element of XML Signature or XML Encryption is not permitted",
        };
    }
    check_xml_text({.text = uri, .what = "namespace"});

    xmlNode *element = xmlNewDocNode(parent->doc, nullptr, BAD_CAST name.c_str(), nullptr);
    if (element == nullptr || xmlAddChild(parent, element) == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::OUT_OF_MEMORY,
            .message = "no memory for the message",
        };
    }
    if (!uri.empty()) {
        xmlSetNs(element, namespace_for(element, uri));
    }

    add_caller_attributes(element, value.attributes, limits);

    add_caller_children(element, value.children, limits);
}

// The declaration of the namespace `uri` that is in scope for the element: on the element,
// or on an element around it. A declaration whose prefix has a different meaning at the
// element is not in scope. Throws an internal error if there is none: the code of a
// message did not declare the namespace.
xmlNs *namespace_in_scope(xmlNode *element, std::string_view uri) {
    // The XML namespace has the prefix "xml" without a declaration. libxml2 has it for
    // each document, and it cannot be declared again.
    if (uri == NS_XML) {
        xmlNs *implicit_namespace = xmlSearchNs(element->doc, element, BAD_CAST "xml");
        if (implicit_namespace != nullptr) {
            return implicit_namespace;
        }
    }
    for (xmlNode *node = element; node != nullptr && node->type == XML_ELEMENT_NODE;
         node = node->parent) {
        for (xmlNs *item = node->nsDef; item != nullptr; item = item->next) {
            if (item->href == nullptr || item->prefix == nullptr ||
                uri != reinterpret_cast<const char *>(item->href)) {
                continue;
            }
            if (xmlSearchNs(element->doc, element, item->prefix) == item) {
                return item;
            }
        }
    }
    throw Refusal{
        .reason = ErrorReason::INTERNAL_ERROR,
        .detail = ErrorDetail::NAMESPACE,
        .message = "the message has no declaration for a namespace",
    };
}

// Puts `name` in `scratch` with a zero byte at its end, and returns the text for libxml2.
// libxml2 wants a name with that byte, and a std::string_view does not always have it.
// libxml2 makes its own copy of the name (xmlStrdup in xmlNewDocNode and in xmlNewNsProp),
// so one `scratch` is used again for each name: assign() uses the memory that `scratch`
// has already, and gets more only for a name that is longer than each name before it.
static const xmlChar *name_for_libxml(std::string_view name, std::string &scratch) {
    scratch.assign(name);
    return BAD_CAST scratch.c_str();
}

// Makes the element that `value` describes: the root of the document if `parent` is
// nullptr, and a child of `parent` if not. The function calls itself for each level: the
// code of the messages gives the number of levels.
static void build_element(xmlDoc *document, xmlNode *parent, const Element &value,
                          std::string &scratch, const Limits &limits) {
    xmlNode *element =
        xmlNewDocNode(document, nullptr, name_for_libxml(value.name.local_name, scratch), nullptr);
    if (element == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::OUT_OF_MEMORY,
            .message = "no memory for the message",
        };
    }
    if (parent == nullptr) {
        xmlDocSetRootElement(document, element);
    } else if (xmlAddChild(parent, element) == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::OUT_OF_MEMORY,
            .message = "no memory for the message",
        };
    }

    for (const Namespace &declaration : value.namespaces) {
        check_xml_text({.text = declaration.uri, .what = "namespace"});
        if (xmlNewNs(element, BAD_CAST declaration.uri.c_str(),
                     BAD_CAST declaration.prefix.c_str()) == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::NAMESPACE,
                .message = "a namespace cannot be declared",
            };
        }
    }
    if (!value.name.namespace_uri.empty()) {
        xmlSetNs(element, namespace_in_scope(element, value.name.namespace_uri));
    }

    for (const Attribute &attribute : value.attributes) {
        if (!attribute.value.has_value()) {
            continue;
        }
        check_xml_text({.text = attribute.value.value(), .what = attribute.name.local_name});
        xmlNs *attribute_namespace = nullptr;
        if (!attribute.name.namespace_uri.empty()) {
            attribute_namespace = namespace_in_scope(element, attribute.name.namespace_uri);
        }
        // The value becomes a text node: it is data, never markup.
        if (xmlNewNsProp(element, attribute_namespace,
                         name_for_libxml(attribute.name.local_name, scratch),
                         BAD_CAST attribute.value.value().c_str()) == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::OUT_OF_MEMORY,
                .message = "no memory for the message",
            };
        }
    }
    add_caller_attributes(element, value.caller_attributes, limits);

    if (value.text.has_value()) {
        add_text(element, value.text.value());
    }
    for (const Element &child : value.children) {
        build_element(document, element, child, scratch, limits);
    }
    add_caller_children(element, value.caller_content, limits);
}

Doc build_document(const Element &root, const Limits &limits) {
    Doc document(xmlNewDoc(BAD_CAST "1.0"));
    if (document == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::OUT_OF_MEMORY,
            .message = "no memory for the message",
        };
    }
    // The memory for the names: see name_for_libxml.
    std::string scratch;
    build_element(document.get(), nullptr, root, scratch, limits);
    return document;
}

} // namespace xml
