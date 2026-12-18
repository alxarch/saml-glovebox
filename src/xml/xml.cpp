#include "xml.hpp"

#include <cstdint>
#include <set>
#include <string>
#include <vector>

#include <libxml/parser.h>
#include <libxml/valid.h>
#include <libxml/xmlerror.h>
#include <xmlsec/parser.h>

#include "../algorithms.hpp"
#include "../limits.hpp"
#include "../refusal.hpp"

namespace xml {

// True if the value of the attribute is one text, or no text. libxml2 keeps a value as a
// list of nodes. The list has more than one node, or a node that is not text, only for an
// entity reference, and a document with a document type declaration is not accepted.
static bool is_one_text(const xmlAttr *attribute) {
    const xmlNode *value = attribute->children;
    if (value == nullptr) {
        return true;
    }
    return value->type == XML_TEXT_NODE && value->next == nullptr;
}

// The attribute of the element with this name, or nullptr.
static const xmlAttr *find_attribute(const xmlNode *element, const Name &name) {
    for (const xmlAttr *item = element->properties; item != nullptr; item = item->next) {
        if (name.local_name != reinterpret_cast<const char *>(item->name)) {
            continue;
        }
        if (name.namespace_uri.empty() && item->ns == nullptr) {
            return item;
        }
        if (!name.namespace_uri.empty() && item->ns != nullptr &&
            name.namespace_uri == reinterpret_cast<const char *>(item->ns->href)) {
            return item;
        }
    }
    return nullptr;
}

// Examines the bytes of a document before the parser reads them.
//
// - The text must start with `<`, after an optional UTF-8 byte order mark and white space,
//   and must have no NUL byte. Thus the encoding has the ASCII bytes (UTF-8, ISO-8859-1,
//   ASCII), and the counts of `<` and `=` below are correct. UTF-16 and UTF-32 have NUL
//   bytes and are refused.
// - No document type declaration: entities make the parsed document much larger than the
//   text.
// - The number of `<` bytes is not more than 2 times the element limit, and the number of
//   `=` bytes is not more than 2 times the attribute limit. An element has one or two `<`
//   (start tag and end tag), and an attribute has one `=`.
static void check_bytes(const std::string &bytes) {
    size_t start = 0;
    if (bytes.compare(0, 3, "\xEF\xBB\xBF") == 0) {
        start = 3;
    }
    while (start < bytes.size() && is_white_space(bytes[start])) {
        start = start + 1;
    }
    if (start == bytes.size() || bytes[start] != '<') {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NOT_XML,
            .message = "the document is not XML",
        };
    }
    if (bytes.find('\0') != std::string::npos) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::ENCODING,
            .message = "the encoding of the document is not permitted",
        };
    }
    if (bytes.find("<!DOCTYPE") != std::string::npos) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::DOCTYPE,
            .message = "a document type declaration is not permitted",
        };
    }
}

void count_markup(std::string_view text, Counts &counts, const Limits &limits) {
    for (char character : text) {
        if (character == '<') {
            counts.tags = counts.tags + 1;
        } else if (character == '=') {
            counts.equals = counts.equals + 1;
        }
    }
    if (counts.tags > 2 * limits.elements) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::TOO_MANY_ELEMENTS,
            .message = "the document has too many elements",
        };
    }
    if (counts.equals > 2 * limits.attributes) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::TOO_MANY_ATTRIBUTES,
            .message = "the document has too many attributes",
        };
    }
}

// The level of an element in its document: `depth` is 1 for the root, and
// `namespaces_around` is the number of namespace declarations of the elements around it.
struct TreeLevel {
    int64_t depth = 1;
    int64_t namespaces_around = 0;
};

// Examines an element and the elements in it, after the parser. The function calls itself
// for each level. It stops at MAX_ELEMENT_DEPTH, so it cannot use more stack than that.
static void check_tree(xmlNode *element, TreeLevel level, Counts &counts, const Limits &limits) {
    if (level.depth > MAX_ELEMENT_DEPTH) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::TOO_DEEP,
            .message = "the document has too many levels of elements",
        };
    }

    counts.elements = counts.elements + 1;
    if (counts.elements > limits.elements) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::TOO_MANY_ELEMENTS,
            .message = "the document has too many elements",
        };
    }

    int64_t attributes = 0;
    for (xmlAttr *item = element->properties; item != nullptr; item = item->next) {
        attributes = attributes + 1;
        if (!is_one_text(item)) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::ATTRIBUTE,
                .message = "the value of an attribute is not one text",
            };
        }
    }
    counts.attributes = counts.attributes + attributes;
    if (attributes > MAX_ELEMENT_ATTRIBUTES || counts.attributes > limits.attributes) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::TOO_MANY_ATTRIBUTES,
            .message = "the document has too many attributes",
        };
    }

    int64_t namespaces = level.namespaces_around;
    for (xmlNs *item = element->nsDef; item != nullptr; item = item->next) {
        namespaces = namespaces + 1;
        if (xmlStrlen(item->href) > limits.namespace_uri_bytes ||
            xmlStrlen(item->prefix) > limits.namespace_prefix_bytes) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::NAMESPACE_TOO_LONG,
                .message = "a namespace declaration is too long",
            };
        }
    }
    if (namespaces > limits.namespaces) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::TOO_MANY_NAMESPACES,
            .message = "an element has too many namespace declarations",
        };
    }

    for (xmlNode *child = element->children; child != nullptr; child = child->next) {
        if (child->type == XML_ELEMENT_NODE) {
            check_tree(child, {.depth = level.depth + 1, .namespaces_around = namespaces}, counts,
                       limits);
        }
    }
}

Doc parse(const std::string &bytes, size_t max_bytes, const Limits &limits) {
    Counts counts;
    return parse_counted(bytes, max_bytes, counts, limits);
}

// Parses the bytes into a document, after the checks of the bytes. Throws a Refusal for
// text that is not XML with namespaces, for a document type declaration and for a document
// with no root element. The caller examines the tree.
static Doc parse_bytes(const std::string &bytes) {
    // xmlSecParseMemory uses the parser options that start_libraries set: no network, and
    // the limits of the parser itself are on.
    xmlResetLastError();
    Doc document(xmlSecParseMemory(reinterpret_cast<const xmlSecByte *>(bytes.data()),
                                   static_cast<xmlSecSize>(bytes.size()), 0));
    if (document == nullptr) {
        const xmlError *error = xmlGetLastError();
        if (error != nullptr && error->code == XML_ERR_RESOURCE_LIMIT) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::PARSER_LIMIT,
                .message = "the document is over a limit of the XML parser",
            };
        }
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NOT_XML,
            .message = "the document is not XML",
        };
    }
    if (document->intSubset != nullptr || document->extSubset != nullptr) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::DOCTYPE,
            .message = "a document type declaration is not permitted",
        };
    }
    // The parser gives a document also for an error that it can continue after, for
    // example a prefix with no namespace declaration. Such a document is refused: two
    // readers can understand it in two ways.
    const xmlError *warning = xmlGetLastError();
    if (warning != nullptr && warning->level >= XML_ERR_ERROR) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NOT_XML,
            .message = "the document is not correct XML with namespaces",
        };
    }
    if (xmlDocGetRootElement(document.get()) == nullptr) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NOT_XML,
            .message = "the document has no root element",
        };
    }
    return document;
}

Doc parse_counted(const std::string &bytes, size_t max_bytes, Counts &counts,
                  const Limits &limits) {
    if (bytes.size() > max_bytes) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::DOCUMENT_TOO_LARGE,
            .message = "the document is too large",
        };
    }
    check_bytes(bytes);
    count_markup(bytes, counts, limits);
    Doc document = parse_bytes(bytes);
    check_tree(xmlDocGetRootElement(document.get()), TreeLevel{}, counts, limits);
    return document;
}

Doc parse_own(const std::string &bytes, size_t max_bytes) {
    if (bytes.size() > max_bytes) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::DOCUMENT_TOO_LARGE,
            .message = "the document is too large",
        };
    }
    check_bytes(bytes);
    return parse_bytes(bytes);
}

static void collect_ids(xmlNode *element, std::vector<xmlAttr *> &ids);

DetachedNodes parse_added_content(xmlNode *parent, std::string_view text, Counts &counts,
                                  const Limits &limits) {
    if (text.find('\0') != std::string::npos) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::ENCODING,
            .message = "the encoding of the data is not permitted",
        };
    }
    if (text.find("<!DOCTYPE") != std::string::npos) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::DOCTYPE,
            .message = "a document type declaration is not permitted",
        };
    }
    count_markup(text, counts, limits);

    // The parser uses the options that start_libraries set, as for a document.
    xmlNode *first = nullptr;
    xmlResetLastError();
    xmlParserErrors result =
        xmlParseInNodeContext(parent, text.data(), static_cast<int32_t>(text.size()),
                              xmlSecParserGetDefaultOptions(), &first);
    DetachedNodes content(first);
    if (result != XML_ERR_OK) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NOT_XML,
            .message = "the data is not XML",
        };
    }
    // The parser gives content also for an error that it can continue after, for example a
    // prefix with no namespace declaration. The rule for a document applies.
    const xmlError *warning = xmlGetLastError();
    if (warning != nullptr && warning->level >= XML_ERR_ERROR) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NOT_XML,
            .message = "the data is not correct XML with namespaces",
        };
    }

    // The level of the new elements, and the namespace declarations of the elements around.
    TreeLevel level;
    for (xmlNode *around = parent; around != nullptr && around->type == XML_ELEMENT_NODE;
         around = around->parent) {
        level.depth = level.depth + 1;
        for (xmlNs *item = around->nsDef; item != nullptr; item = item->next) {
            level.namespaces_around = level.namespaces_around + 1;
        }
    }
    std::vector<xmlAttr *> ids;
    for (xmlNode *node = content.get(); node != nullptr; node = node->next) {
        if (node->type == XML_ELEMENT_NODE) {
            check_tree(node, level, counts, limits);
            collect_ids(node, ids);
        }
    }
    std::set<std::string> values;
    for (xmlAttr *item : ids) {
        XmlText value(xmlNodeListGetString(item->doc, item->children, 1));
        if (value == nullptr) {
            continue;
        }
        if (xmlGetID(item->doc, value.get()) != nullptr ||
            !values.insert(reinterpret_cast<const char *>(value.get())).second) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::DUPLICATE_ID,
                .message = "two elements have the same ID",
            };
        }
    }
    return content;
}

void replace_with_content(xmlNode *replaced, DetachedNodes content) {
    // Register the IDs before the tree changes. If one cannot be registered, remove the
    // IDs that this call registered and throw with the document as it was. `content` is
    // the result of parse_added_content, so each of its IDs is new.
    std::vector<xmlNode *> elements;
    for (xmlNode *node = content.get(); node != nullptr; node = node->next) {
        if (node->type == XML_ELEMENT_NODE) {
            elements.push_back(node);
        }
    }
    try {
        for (xmlNode *element : elements) {
            register_ids_in(element);
        }
    } catch (...) {
        for (xmlNode *element : elements) {
            remove_ids_in(element);
        }
        throw;
    }

    xmlNode *node = content.release();
    while (node != nullptr) {
        xmlNode *next = node->next;
        node->next = nullptr;
        node->prev = nullptr;
        // A text node can be merged with the text before it, and then released.
        xmlAddPrevSibling(replaced, node);
        node = next;
    }
    remove_node(replaced);
}

// Registers one attribute as an ID. Throws a Refusal if a different element has the ID.
static void register_id(xmlAttr *item) {
    xmlDoc *document = item->parent->doc;
    XmlText value(xmlNodeListGetString(document, item->children, 1));
    if (value == nullptr) {
        return;
    }
    xmlAttr *other = xmlGetID(document, value.get());
    if (other == nullptr) {
        if (xmlAddID(nullptr, document, value.get(), item) == nullptr) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::ID,
                .message = "an ID attribute cannot be registered",
            };
        }
    } else if (other != item) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::DUPLICATE_ID,
            .message = "two elements have the same ID",
        };
    }
}

// Adds the ID attributes of `element` and of the elements in it to `ids`: the `ID`
// attribute of each element, and the `Id` attribute of the XML Encryption elements. Throws
// a Refusal ("malformed") for an `xml:id` attribute.
static void collect_ids(xmlNode *element, std::vector<xmlAttr *> &ids) {
    static const char XML_NAMESPACE[] = "http://www.w3.org/XML/1998/namespace";
    static const char XENC_NAMESPACE[] = "http://www.w3.org/2001/04/xmlenc#";

    bool xenc =
        element->ns != nullptr && xmlStrEqual(element->ns->href, BAD_CAST XENC_NAMESPACE) == 1;
    for (xmlAttr *item = element->properties; item != nullptr; item = item->next) {
        if (item->ns != nullptr) {
            if (xmlStrEqual(item->ns->href, BAD_CAST XML_NAMESPACE) == 1 &&
                xmlStrEqual(item->name, BAD_CAST "id") == 1) {
                throw Refusal{
                    .reason = ErrorReason::MALFORMED,
                    .detail = ErrorDetail::XML_ID,
                    .message = "an xml:id attribute is not permitted",
                };
            }
            continue;
        }
        bool is_id = xmlStrEqual(item->name, BAD_CAST "ID") == 1;
        if (xenc && xmlStrEqual(item->name, BAD_CAST "Id") == 1) {
            is_id = true;
        }
        if (is_id) {
            ids.push_back(item);
        }
    }
    // The depth of the tree is not more than MAX_ELEMENT_DEPTH: check_tree examined it.
    for (xmlNode *child = element->children; child != nullptr; child = child->next) {
        if (child->type == XML_ELEMENT_NODE) {
            collect_ids(child, ids);
        }
    }
}

void register_ids_in(xmlNode *element) {
    std::vector<xmlAttr *> ids;
    collect_ids(element, ids);
    for (xmlAttr *item : ids) {
        register_id(item);
    }
}

void register_ids(xmlDoc *document) {
    register_ids_in(xmlDocGetRootElement(document));
}

void remove_ids_in(xmlNode *element) {
    if (element == nullptr || element->type != XML_ELEMENT_NODE) {
        return;
    }
    bool xenc = element->ns != nullptr && xmlStrEqual(element->ns->href, BAD_CAST NS_XENC) == 1;
    for (xmlAttr *item = element->properties; item != nullptr; item = item->next) {
        if (item->ns != nullptr) {
            continue;
        }
        bool is_id = xmlStrEqual(item->name, BAD_CAST "ID") == 1;
        if (xenc && xmlStrEqual(item->name, BAD_CAST "Id") == 1) {
            is_id = true;
        }
        if (is_id) {
            xmlRemoveID(element->doc, item);
        }
    }
    for (xmlNode *child = element->children; child != nullptr; child = child->next) {
        remove_ids_in(child);
    }
}

void remove_node(xmlNode *node) {
    if (node == nullptr) {
        return;
    }
    remove_ids_in(node);
    xmlUnlinkNode(node);
    xmlFreeNode(node);
}

// The first node from `node` on, in the list of its siblings, that is an element, or
// nullptr if there is none.
static xmlNode *next_element(xmlNode *node) {
    for (xmlNode *current = node; current != nullptr; current = current->next) {
        if (current->type == XML_ELEMENT_NODE) {
            return current;
        }
    }
    return nullptr;
}

xmlNode *ChildPosition::operator*() const {
    return element;
}

ChildPosition &ChildPosition::operator++() {
    element = next;
    next = nullptr;
    if (element != nullptr) {
        next = next_element(element->next);
    }
    return *this;
}

bool ChildPosition::operator!=(const ChildPosition &other) const {
    return element != other.element;
}

ChildPosition ChildElements::begin() const {
    // A Node that is no element has no children.
    if (parent == nullptr) {
        return ChildPosition();
    }
    ChildPosition position = {.element = next_element(parent->children)};
    if (position.element != nullptr) {
        position.next = next_element(position.element->next);
    }
    return position;
}

ChildPosition ChildElements::end() const {
    return ChildPosition();
}

// The value of an attribute, as a view of the text that the document has. Nothing if
// `attribute` is nullptr. check_element makes sure that each value is one text.
static std::optional<std::string_view> attribute_value(const xmlAttr *attribute) {
    if (attribute == nullptr) {
        return std::nullopt;
    }
    if (!is_one_text(attribute)) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ATTRIBUTE,
            .message = "the value of an attribute is not one text",
        };
    }
    if (attribute->children == nullptr || attribute->children->content == nullptr) {
        return std::string_view("");
    }
    return std::string_view(reinterpret_cast<const char *>(attribute->children->content));
}

// ---- Node ----

Node::Node(xmlNode *element) : raw(element) {
    if (element == nullptr || element->type != XML_ELEMENT_NODE) {
        raw = nullptr;
    }
}

Node Node::missing() {
    return Node();
}

Node root_of(xmlDoc *document) {
    return Node(xmlDocGetRootElement(document));
}

bool Node::exists() const {
    return raw != nullptr;
}

std::optional<Node> Node::if_exists() const {
    if (raw == nullptr) {
        return std::nullopt;
    }
    return *this;
}

Name Node::name() const {
    Name result;
    if (raw == nullptr) {
        return result;
    }
    result.local_name = reinterpret_cast<const char *>(raw->name);
    if (raw->ns != nullptr) {
        result.namespace_uri = reinterpret_cast<const char *>(raw->ns->href);
    }
    return result;
}

std::string Node::local_name() const {
    return std::string(name().local_name);
}

Node Node::parent() const {
    if (raw == nullptr) {
        return Node();
    }
    return Node(raw->parent);
}

NodeChildren Node::children() const {
    NodeChildren result = {.elements = {.parent = raw}};
    return result;
}

NodeChildren Node::children(const Name &wanted) const {
    NodeChildren result = {
        .elements = {.parent = raw},
        .wanted = wanted,
        .any = false,
    };
    return result;
}

size_t Node::count() const {
    size_t result = 0;
    for (Node child : children()) {
        (void)child;
        result = result + 1;
    }
    return result;
}

size_t Node::count(const Name &wanted) const {
    size_t result = 0;
    for (Node child : children(wanted)) {
        (void)child;
        result = result + 1;
    }
    return result;
}

std::optional<Node> Node::find_child(const Name &wanted) const {
    for (Node child : children(wanted)) {
        return child;
    }
    return std::nullopt;
}

Node Node::expect_child(const Name &wanted, ErrorDetail reason) const {
    std::optional<Node> child = find_child(wanted);
    if (!child.has_value()) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = reason,
            .message = "the element " + local_name() + " has no " + std::string(wanted.local_name),
        };
    }
    return child.value();
}

Node Node::expect_one_child(const Name &wanted, ErrorDetail reason) const {
    std::optional<Node> child = find_child(wanted);
    if (count(wanted) != 1 || !child.has_value()) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = reason,
            .message = "the element " + local_name() + " does not have one " +
                       std::string(wanted.local_name),
        };
    }
    return child.value();
}

std::optional<Node> Node::find_one_child(const Name &wanted) const {
    if (count(wanted) != 1) {
        return std::nullopt;
    }
    return find_child(wanted);
}

std::optional<Node> Node::expect_at_most_one_child(const Name &wanted, ErrorDetail reason) const {
    if (count(wanted) > 1) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = reason,
            .message = "the element " + local_name() + " has more than one " +
                       std::string(wanted.local_name),
        };
    }
    return find_child(wanted);
}

std::optional<std::string_view> Node::attr(const char *attribute) const {
    return attr(Name{attribute});
}

std::optional<std::string_view> Node::attr(const Name &attribute) const {
    if (raw == nullptr) {
        return std::nullopt;
    }
    return attribute_value(find_attribute(raw, attribute));
}

std::string Node::expect_text() const {
    if (count() > 0) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::TEXT,
            .message = "an element that can have only text has an element in it: " + local_name(),
        };
    }
    return all_text();
}

std::string Node::all_text() const {
    if (raw == nullptr) {
        return "";
    }
    XmlText text(xmlNodeGetContent(raw));
    if (text == nullptr) {
        return "";
    }
    return std::string(reinterpret_cast<const char *>(text.get()));
}

std::vector<std::string> Node::expect_texts(const Name &wanted) const {
    std::vector<std::string> result;
    for (Node child : children(wanted)) {
        result.push_back(std::string(trim(child.expect_text())));
    }
    return result;
}

// The text of libxml2 as a std::string. "" for nullptr.
static std::string text_of(const xmlChar *text) {
    if (text == nullptr) {
        return "";
    }
    return std::string(reinterpret_cast<const char *>(text));
}

static bool is_text_node(const xmlNode *node) {
    return node->type == XML_TEXT_NODE || node->type == XML_CDATA_SECTION_NODE;
}

std::vector<ElementAttribute> Node::attributes() const {
    std::vector<ElementAttribute> result;
    if (raw == nullptr) {
        return result;
    }
    for (xmlAttr *item = raw->properties; item != nullptr; item = item->next) {
        ElementAttribute entry = {.name = text_of(item->name)};
        if (item->ns != nullptr) {
            entry.namespace_uri = text_of(item->ns->href);
        }
        XmlText value(xmlNodeListGetString(raw->doc, item->children, 1));
        entry.value = text_of(value.get());
        result.push_back(entry);
    }
    return result;
}

std::string Node::own_text() const {
    std::string text;
    for (const NodeContent &item : content()) {
        text += item.text;
    }
    return text;
}

std::vector<NodeContent> Node::content() const {
    std::vector<NodeContent> result;
    if (raw == nullptr) {
        return result;
    }
    // `text` collects the text between two child elements.
    std::string text;
    for (xmlNode *child = raw->children; child != nullptr; child = child->next) {
        if (is_text_node(child)) {
            text += text_of(child->content);
        } else if (child->type == XML_ELEMENT_NODE) {
            if (!text.empty()) {
                result.push_back(NodeContent{.text = text});
                text.clear();
            }
            result.push_back(NodeContent{.element = Node(child)});
        }
    }
    if (!text.empty()) {
        result.push_back(NodeContent{.text = text});
    }
    return result;
}

std::optional<std::string> Node::namespace_of_prefix(const std::string &prefix) const {
    for (Node current = *this; current.exists(); current = current.parent()) {
        for (xmlNs *item = current.raw->nsDef; item != nullptr; item = item->next) {
            if (text_of(item->prefix) == prefix) {
                return text_of(item->href);
            }
        }
    }
    return std::nullopt;
}

Doc copy_to_own_document(Node element) {
    Doc document(xmlNewDoc(BAD_CAST "1.0"));
    if (document == nullptr) {
        return nullptr;
    }
    xmlNode *copy = xmlDocCopyNode(element.raw, document.get(), 1);
    if (copy == nullptr) {
        return nullptr;
    }
    xmlDocSetRootElement(document.get(), copy);
    for (Node current = element; current.exists(); current = current.parent()) {
        for (xmlNs *item = current.raw->nsDef; item != nullptr; item = item->next) {
            // xmlNewNs does nothing for a prefix that `copy` has.
            xmlNewNs(copy, item->href, item->prefix);
        }
    }
    return document;
}

Node NodePosition::operator*() const {
    return Node(*position);
}

void NodePosition::skip_other_names() {
    while (!any && position.element != nullptr && Node(position.element).name() != wanted) {
        ++position;
    }
}

NodePosition &NodePosition::operator++() {
    ++position;
    skip_other_names();
    return *this;
}

bool NodePosition::operator!=(const NodePosition &other) const {
    return position != other.position;
}

NodePosition NodeChildren::begin() const {
    NodePosition result = {
        .position = elements.begin(),
        .wanted = wanted,
        .any = any,
    };
    result.skip_other_names();
    return result;
}

NodePosition NodeChildren::end() const {
    NodePosition result = {.position = elements.end()};
    return result;
}

} // namespace xml
