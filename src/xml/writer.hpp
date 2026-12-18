// The writing of XML: an outgoing message as data, and the document of libxml2 that is
// made from it. SPECIFICATION.md, section 8.
//
// The XML is made with the tree functions of libxml2 and never by joining text, so a value
// of the caller cannot become markup.
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <libxml/tree.h>

#include "../limits.hpp"
#include "../xml_shape.hpp"
#include "doc.hpp"
#include "names.hpp"

namespace xml {

// A text for an XML document. `what` names the text in an error. The members are views: the
// struct is for the argument of one call.
struct NamedText {
    std::string_view text;
    std::string_view what;
};

// Refuses text that XML cannot have: a control character other than tab, line feed and
// carriage return. The text of a request is UTF-8: the JSON reader examined that.
void check_xml_text(const NamedText &value);

// ---- An outgoing message as data ----
//
// The code of a message says what the XML is, and does not do the steps to make it: it
// makes one Element with its attributes and its children, and build_document makes the
// document of libxml2 from it. The form is the same as a tree of elements in JSX:
//
//     Element name_id = {
//         .name = SAML.NameID,
//         .attributes = {
//             {{"Format"}, value.format},
//             {{"NameQualifier"}, value.name_qualifier},
//         },
//         .text = value.value,
//     };
//
// A part that is not always there, or that is there more than one time, is added to
// `attributes` or `children` after that with `if`, `for` and push_back.

// One attribute of an Element. The name is in braces: `{{"Format"}, value}` for an
// attribute with no namespace, `{XSI.nil, "true"}` for one with a namespace.
struct Attribute {
    Name name;
    // An attribute with no value is not written.
    std::optional<std::string> value;
};

// One namespace declaration of an Element: `xmlns:prefix="uri"`.
struct Namespace {
    std::string prefix;
    std::string uri;
};

// One element of an outgoing message. build_document writes the parts in this order: the
// namespace declarations, the attributes, the text, the children, the content of the
// caller.
struct Element {
    Name name;
    std::vector<Attribute> attributes;
    // The declarations that the element has. The namespace of each name must be declared
    // here, or on an element around this one: the root of a message declares `samlp` and
    // `saml`.
    std::vector<Namespace> namespaces;
    // Nothing: the element has no text.
    std::optional<std::string> text;
    std::vector<Element> children;
    // Content with names that the caller gave, for example the content of
    // samlp:Extensions. add_element has the rules for these names.
    std::vector<CallerElementChild> caller_content;
    // Attributes with names that the caller gave, for example the attributes of a
    // saml:AttributeValue that response.verify returned. add_element has the rules for
    // these names.
    std::vector<ElementAttribute> caller_attributes;
};

// The declaration of the namespace `uri` that is in scope for the element: on the element,
// or on an element around it. A declaration whose prefix has a different meaning at the
// element is not in scope. Throws an internal error if there is none.
xmlNs *namespace_in_scope(xmlNode *element, std::string_view uri);

// A document of libxml2 with `root` as its root element. The values become text nodes, so
// a value cannot become markup. Throws the Refusal "invalid_params" if a value has a
// character that XML cannot have, or if the content of the caller breaks a rule of
// add_element.
Doc build_document(const Element &root, const Limits &limits);

// Adds the element that `value` describes as a child of `parent`, with its attributes and
// its content. Throws the Refusal "invalid_params" for a name that is not an XML name, and
// for an element in the XML Signature or XML Encryption namespace.
void add_element(xmlNode *parent, const CallerElement &value, const Limits &limits);

} // namespace xml
