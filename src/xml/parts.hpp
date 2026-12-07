// Each node of an element, for a reader that must use each node: the strict reader of the
// descriptor (the files descriptor_read*.cpp). The other readers of the process read only
// the nodes that they use.
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "names.hpp"
#include "xml.hpp"

namespace xml {

// One attribute of an element. The name is a view of the document: it is valid while the
// document is. The value is a copy.
struct AttributeItem {
    Name name;
    std::string value;
};

// The parts of an element. A namespace declaration is not an attribute here. A comment is
// not in the parts: a signature does not cover comments.
struct ElementParts {
    std::vector<AttributeItem> attributes;
    // The child elements, in document order.
    std::vector<Node> elements;
    // The text and CDATA children, together in document order.
    std::string text;
    // True if the element has a processing instruction as a child.
    bool processing_instruction = false;
    // True if the element has a child of another kind, for example an entity reference.
    bool other_node = false;
};

// The parts of an element.
ElementParts element_parts(Node element);

// The namespace URI of `prefix` at `element`: the declaration on the element or on an
// element around it. "" is the default namespace. Nothing if no declaration is in scope.
std::optional<std::string> prefix_namespace(Node element, std::string_view prefix);

} // namespace xml
