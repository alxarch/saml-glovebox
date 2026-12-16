// The neutral XML shapes that the XML layer and the SAML model both use. This header is
// below both layers: it has no SAML policy, no settings and no process state.
#pragma once

#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "xml/forward.hpp"

struct ElementAttribute {
    // Nothing for an attribute with no namespace.
    std::optional<std::string> namespace_uri;
    std::string name;
    std::string value;
};

// The shape `Element` of the API: XML that is not SAML core, for example the content of
// Extensions. The caller gives its names. xml::Element is a different type: an element that
// the process writes.
// The children are in document order. A child is an element, or text.
// A text child of an Element.
struct CallerText {
    std::string text;
};

struct CallerElement;

// One child of an Element: text or an element. The pointer is the indirection that a
// recursive sum type needs; it is shared so a result can be copied.
using CallerElementChild = std::variant<CallerText, std::shared_ptr<CallerElement>>;

struct CallerElement {
    // "" for an element with no namespace.
    std::string namespace_uri;
    std::string name;
    std::vector<ElementAttribute> attributes;
    std::vector<CallerElementChild> children;

    // An element of a verified message with its attributes and its content. Comments and
    // processing instructions are not in the result. Nothing for an element in the XML
    // Signature or XML Encryption namespace: the result cannot represent one. Throws a
    // Refusal "limit" if the JSON of the element alone is larger than a response line.
    static std::optional<CallerElement> from_element(xml::Node element);
};
