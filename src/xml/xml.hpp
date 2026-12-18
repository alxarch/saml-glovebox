// XML that the process reads: a SAML message, or a metadata document. Each document goes
// through parse, which has the rules of SPECIFICATION.md, section 6.3.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "../handles.hpp"
#include "../limits.hpp"
#include "../text.hpp"
#include "../words.hpp"
#include "../xml_shape.hpp"
#include "children.hpp"
#include "doc.hpp"
#include "names.hpp"

namespace xml {

// The counts of one message: its text, and the text of the data that was decrypted in it.
// The limits are for the sum.
struct Counts {
    // The `<` and `=` bytes of the text that a parser got.
    int64_t tags = 0;
    int64_t equals = 0;
    // The elements and the attributes of the parsed trees.
    int64_t elements = 0;
    int64_t attributes = 0;
};

// Parses one XML document. Throws a Refusal ("limit" or "malformed") if the bytes break a
// rule: the size, a document type declaration, an encoding that is not ASCII-compatible,
// too many elements or attributes, too many levels, too many namespace declarations.
// The checks on the bytes are before the parser, because the parser uses memory for each
// element. The returned document has a root element.
Doc parse(const std::string &bytes, size_t max_bytes, const Limits &limits);

// The same, and adds the counts of the document to `counts`.
Doc parse_counted(const std::string &bytes, size_t max_bytes, Counts &counts, const Limits &limits);

// Parses XML that the process wrote itself, to read it back: the descriptor of the local
// entity. The rules of parse on the bytes and on the form of the document apply. The limits
// of the settings do not apply: they are for the XML of other parties, and the descriptor
// XML has more namespace declarations than the smallest limit.
Doc parse_own(const std::string &bytes, size_t max_bytes);

// Examines text before a parser reads it into a document that has `counts` already, and
// adds the `<` and `=` bytes of the text to `counts`. Throws a Refusal ("limit") if the sum
// is more than 2 times the element limit or the attribute limit. Decrypted data goes
// through this function before it is put in the document.
void count_markup(std::string_view text, Counts &counts, const Limits &limits);

// Parses decrypted data as content of `parent`, with the namespace declarations of `parent`
// and of the elements around it. The document does not change: the result is not in the
// tree. The rules for a document apply, with the levels and the namespace declarations of
// the elements around the new nodes, and the counts of the new data are added to `counts`.
// An ID of the new elements must not be in the document. Throws a Refusal if a rule is
// broken.
DetachedNodes parse_added_content(xmlNode *parent, std::string_view text, Counts &counts,
                                  const Limits &limits);

// Puts `content` in the place of `replaced`, releases `replaced`, and registers the IDs of
// the new elements. `content` is the result of parse_added_content for the parent of
// `replaced`.
void replace_with_content(xmlNode *replaced, DetachedNodes content);

// Registers the IDs of the document, so that a signature reference `#id` finds its
// element: the `ID` attribute of each element, and the `Id` attribute of the XML Encryption
// elements. Throws a Refusal ("malformed") if one ID value is on two elements, or if an
// element has an `xml:id` attribute. The parser registers `xml:id` as an ID by itself, so a
// message could use it to make a reference find a different element.
void register_ids(xmlDoc *document);

// The same for one element and the elements in it, for data that was put in the document
// after register_ids, for example decrypted data.
void register_ids_in(xmlNode *element);

// Removes the IDs that register_ids registered in `element` and in the elements in it.
// Call it before a subtree of the document is freed: libxml2 keeps a pointer to each ID
// attribute in the ID table, and a freed attribute would leave a dangling entry.
void remove_ids_in(xmlNode *element);

// Removes `node` from its document and frees it. The function first removes the IDs in
// `node` and in its child elements. Use this function for a node that is in a document.
void remove_node(xmlNode *node);

// ---- Node: one element, with methods ----

struct NodeChildren;
struct NodeContent;

// One element of a parsed document, or no element. A Node does not own the element: the
// document owns it, and a Node is only valid while the document is. A Node is a pointer,
// so a copy is cheap.
//
// A child that can be absent comes as std::optional<Node>: the code must say what it does
// when the child is not there. The standard methods of std::optional do this:
//
//     std::optional<Node> status = root.find_child(SAMLP.Status);
//     if (!status.has_value()) { ... }
//     request.name_id_policy =
//         root.find_child(SAMLP.NameIDPolicy).transform(NameIdPolicy::from_element);
//     Node subject = assertion.find_child(SAML.Subject).value_or(xml::MISSING);
//
// xml::MISSING is the Node of no element. Its methods give nothing, "" or 0, and a
// `for` loop over its children runs zero times. Use it with value_or only where an absent
// element is correct.
//
// A method whose name starts with expect_ throws a Refusal ("malformed") when the element
// breaks its rule. The other methods never throw.
struct Node {
    // The element of libxml2, for a call to a C library. nullptr for no element.
    xmlNode *raw = nullptr;

    Node() = default;
    // A Node from an element of libxml2. nullptr gives no element.
    Node(xmlNode *element);
    // The Node of no element. The code uses the constant xml::MISSING, which is made with
    // this function.
    static Node missing();

    // Two Nodes are equal if they are the same element of the document (or both are
    // MISSING). The compiler writes the comparison (`= default`): it compares `raw`.
    bool operator==(const Node &other) const = default;

    // True if the Node is an element.
    bool exists() const;
    // The Node, or nothing for no element. Use it for a Node that can be MISSING, such as one
    // from a pointer of libxml2. A MISSING that becomes a std::optional<Node> without this
    // method is an optional with a value.
    std::optional<Node> if_exists() const;
    // The name of the element: `if (child.name() == SAML.Assertion)`. Two empty texts for
    // no element, which is equal to no name of xml_names.hpp. The texts are in the document.
    Name name() const;
    // The local name as a std::string, for a message or a result.
    std::string local_name() const;
    Node parent() const;

    // The child elements for a `for` loop, in document order: all, or those with a name.
    //     for (Node audience : restriction.children(SAML.Audience)) { ... }
    NodeChildren children() const;
    NodeChildren children(const Name &wanted) const;
    size_t count() const;
    size_t count(const Name &wanted) const;

    // The first child with this name, or nothing.
    std::optional<Node> find_child(const Name &wanted) const;
    // The one child with this name, or nothing if the element has none or more than one.
    std::optional<Node> find_one_child(const Name &wanted) const;
    // The one child with this name. Throws a Refusal ("malformed", `reason`) if the element
    // has none, or more than one.
    Node expect_one_child(const Name &wanted, ErrorDetail reason) const;
    // The child with this name, or nothing. Throws a Refusal ("malformed", `reason`) if the
    // element has more than one.
    std::optional<Node> expect_at_most_one_child(const Name &wanted, ErrorDetail reason) const;

    // The value of the attribute with no namespace, or nothing if the element does not have
    // it. The methods of std::optional give the other forms:
    //
    //     element.attr("ID").value_or("")              "" if there is no ID
    //     element.attr("Format").transform(trim)       no white space around the value
    //
    // The value is a std::string_view: a view of the text that the document has, as a
    // string of Go. It has no copy of the characters. It is only valid while the document
    // is, and while the element is in it: do not use a view after code that removes or
    // replaces elements (decryption does). A copy has no such limit:
    //
    //     element.attr("Format").transform(trim).transform(copy_text)
    std::optional<std::string_view> attr(const char *attribute) const;
    // The same, for an attribute in a namespace: `value.attr(XSI.type)`.
    std::optional<std::string_view> attr(const Name &attribute) const;

    // The text of an element that can have only text, as simple_text: throws a Refusal
    // ("malformed") if the element has an element in it. "" for no element.
    std::string expect_text() const;
    // All the text in the element, with the text of the elements in it. "" for no element.
    std::string all_text() const;
    // trim(expect_text()) of each child with this name.
    std::vector<std::string> expect_texts(const Name &wanted) const;

    // Each attribute of the element, in document order.
    std::vector<ElementAttribute> attributes() const;
    // The text that is directly in the element, without the text of its child elements.
    std::string own_text() const;
    // The content of the element in document order: its child elements, and the text
    // between them. Comments and processing instructions are not in the result, and the
    // text around a comment is one text.
    std::vector<NodeContent> content() const;
    // The namespace URI that `prefix` has at this element, from a declaration on the
    // element or on an element around it. "" as prefix is the default namespace. Nothing if
    // no such declaration is there.
    std::optional<std::string> namespace_of_prefix(const std::string &prefix) const;
};

// The Node of no element. A comparison with it is permitted: `node == xml::MISSING` is the
// same as `!node.exists()`.
inline const Node MISSING = Node::missing();

// One item of Node::content(): a child element, or text.
struct NodeContent {
    // The child element, or MISSING for text.
    Node element;
    std::string text;
};

// A document with a copy of `element` as its root. The copy has each namespace declaration
// that is in scope for `element`: its own and those of the elements around it, the nearest
// first. nullptr if there is no memory for the copy.
Doc copy_to_own_document(Node element);

// The root element of a document.
Node root_of(xmlDoc *document);

// The type that children() gives, for a `for` loop. Each item is a Node. The loop makes no
// list: it goes from one child to the next, and its body can remove or replace the child
// that it has. It must not remove a different child. With a name, the position goes over
// the other child elements. xml_children.hpp has the position in all the child elements.
struct NodePosition {
    // A position in all the child elements.
    ChildPosition position;
    // Only the children with this name. `any` true: each child.
    Name wanted;
    bool any = true;

    Node operator*() const;
    NodePosition &operator++();
    bool operator!=(const NodePosition &other) const;
    // Moves the position to the first child from here on that has the name.
    void skip_other_names();
};

struct NodeChildren {
    ChildElements elements;
    Name wanted;
    bool any = true;

    NodePosition begin() const;
    NodePosition end() const;
};

// True if the value of the attribute is one text, or no text. libxml2 keeps a value as a
// list of nodes. The list has more than one node, or a node that is not text, only for an
// entity reference, and a document with a document type declaration is not accepted.
bool is_one_text(const xmlAttr *attribute);

} // namespace xml
