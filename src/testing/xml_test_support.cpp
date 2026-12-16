#include "xml_test_support.hpp"

#include <climits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <libxml/parser.h>
#include <libxml/xpath.h>
#include <libxml/xpathInternals.h>

#include "../build.hpp"
#include "../limits.hpp"
#include "../xml/names.hpp"
#include "../xml/xml.hpp"

namespace {
struct Namespace {
    const char *prefix;
    const char *uri;
};

const Namespace NAMESPACES[] = {
    {"alg", xml::NS_ALG},
    {"ds", xml::NS_DSIG},
    {"dsig11", xml::NS_DSIG11},
    {"eidas", xml::NS_EIDAS},
    {"ext", "https://extension.example.org/ns"},
    {"md", xml::NS_METADATA},
    {"mdattr", xml::NS_MDATTR},
    {"mdrpi", xml::NS_MDRPI},
    {"mdui", xml::NS_MDUI},
    {"idpdisc", xml::NS_IDPDISC},
    {"saml", xml::NS_SAML},
    {"samlp", xml::NS_SAMLP},
    {"shibmd", xml::NS_SHIBMD},
    {"xenc", xml::NS_XENC},
    {"xenc11", xml::NS_XENC11},
    {"xsi", xml::NS_XSI},
    {"xs", xml::NS_XS},
    {"xml", xml::NS_XML},
};

struct XPathContextDeleter {
    void operator()(xmlXPathContext *context) const {
        xmlXPathFreeContext(context);
    }
};
using XPathContext = std::unique_ptr<xmlXPathContext, XPathContextDeleter>;

struct XPathObjectDeleter {
    void operator()(xmlXPathObject *object) const {
        xmlXPathFreeObject(object);
    }
};
using XPathObject = std::unique_ptr<xmlXPathObject, XPathObjectDeleter>;

void register_namespaces(xmlXPathContext *context) {
    for (const Namespace &item : NAMESPACES) {
        if (xmlXPathRegisterNs(context, BAD_CAST item.prefix, BAD_CAST item.uri) != 0) {
            throw std::runtime_error(std::string("cannot register the XPath namespace ") +
                                     item.prefix);
        }
    }
}

std::vector<xmlNode *> evaluate(xmlDoc *document, const std::string &xpath) {
    XPathContext context(xmlXPathNewContext(document));
    if (context == nullptr) {
        throw std::runtime_error("cannot make an XPath context");
    }
    register_namespaces(context.get());
    XPathObject object(xmlXPathEvalExpression(BAD_CAST xpath.c_str(), context.get()));
    if (object == nullptr) {
        throw std::runtime_error("the XPath is not valid: " + xpath);
    }
    if (object->nodesetval == nullptr) {
        return {};
    }
    std::vector<xmlNode *> nodes;
    for (int32_t index = 0; index < object->nodesetval->nodeNr; index++) {
        xmlNode *node = object->nodesetval->nodeTab[static_cast<size_t>(index)];
        if (node == nullptr || node->type != XML_ELEMENT_NODE) {
            throw std::runtime_error("the XPath selects a node that is not an element: " + xpath);
        }
        nodes.push_back(node);
    }
    return nodes;
}

xmlNode *only_node(xmlDoc *document, const XmlMutation &mutation) {
    const std::vector<xmlNode *> nodes = evaluate(document, mutation.xpath);
    if (nodes.size() != 1) {
        throw std::runtime_error("the XPath \"" + mutation.xpath + "\" matched " +
                                 std::to_string(nodes.size()) + " elements, expected 1");
    }
    return nodes.front();
}

std::pair<std::string, std::string> split_qname(const std::string &qname) {
    const size_t colon = qname.find(':');
    if (colon == std::string::npos) {
        return {"", qname};
    }
    return {qname.substr(0, colon), qname.substr(colon + 1)};
}

xmlNs *namespace_of(xmlNode *node, const std::string &prefix) {
    if (prefix.empty()) {
        return nullptr;
    }
    xmlNs *namespace_uri = xmlSearchNs(node->doc, node, BAD_CAST prefix.c_str());
    if (namespace_uri == nullptr) {
        throw std::runtime_error("the prefix \"" + prefix + "\" has no namespace");
    }
    return namespace_uri;
}

xmlNode *parse_fragment(xmlNode *context, std::string_view fragment) {
    if (fragment.size() > static_cast<size_t>(INT_MAX)) {
        throw std::runtime_error("the XML fragment is too large");
    }
    xmlNode *first = nullptr;
    const xmlParserErrors result =
        xmlParseInNodeContext(context, fragment.data(), static_cast<int32_t>(fragment.size()),
                              XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING, &first);
    if (result != XML_ERR_OK || first == nullptr) {
        if (first != nullptr) {
            xmlFreeNodeList(first);
        }
        throw std::runtime_error("the XML fragment is not correct in its context: " +
                                 std::string(fragment.substr(0, 120)));
    }
    return first;
}

// Detaches one node of the parsed fragment list from the list.
xmlNode *take_fragment_node(xmlNode *&node) {
    xmlNode *current = node;
    node = node->next;
    current->next = nullptr;
    current->prev = nullptr;
    return current;
}

template <class Insert> void for_each_fragment_node(xmlNode *first, Insert insert) {
    xmlNode *node = first;
    while (node != nullptr) {
        xmlNode *current = take_fragment_node(node);
        insert(current);
    }
}

void insert_before(xmlNode *target, xmlNode *first) {
    if (target->parent == nullptr) {
        xmlFreeNodeList(first);
        throw std::runtime_error("cannot insert beside the root element");
    }
    for_each_fragment_node(first, [&target](xmlNode *current) {
        if (xmlAddPrevSibling(target, current) == nullptr) {
            throw std::runtime_error("cannot insert an XML fragment");
        }
    });
}

void insert_after(xmlNode *target, xmlNode *first) {
    xmlNode *cursor = target;
    for_each_fragment_node(first, [&cursor](xmlNode *current) {
        if (xmlAddNextSibling(cursor, current) == nullptr) {
            throw std::runtime_error("cannot insert an XML fragment");
        }
        cursor = current;
    });
}

void append(xmlNode *target, xmlNode *first) {
    for_each_fragment_node(first, [&target](xmlNode *current) {
        if (xmlAddChild(target, current) == nullptr) {
            throw std::runtime_error("cannot append an XML fragment");
        }
    });
}

void apply_mutation(xmlDoc *document, const XmlMutation &mutation) {
    xmlNode *node = only_node(document, mutation);
    switch (mutation.action) {
    case XmlMutation::Action::REMOVE:
        xml::remove_node(node);
        return;
    case XmlMutation::Action::CLEAR_CHILDREN: {
        xmlNode *child = node->children;
        while (child != nullptr) {
            xmlNode *next = child->next;
            xml::remove_node(child);
            child = next;
        }
        return;
    }
    case XmlMutation::Action::SET_ATTRIBUTE: {
        const std::pair<std::string, std::string> name = split_qname(mutation.name);
        xmlNs *namespace_uri = namespace_of(node, name.first);
        if (xmlSetNsProp(node, namespace_uri, BAD_CAST name.second.c_str(),
                         BAD_CAST mutation.value.c_str()) == nullptr) {
            throw std::runtime_error("cannot set the attribute " + mutation.name);
        }
        return;
    }
    case XmlMutation::Action::REMOVE_ATTRIBUTE: {
        const std::pair<std::string, std::string> name = split_qname(mutation.name);
        xmlNs *namespace_uri = namespace_of(node, name.first);
        xmlAttr *attribute = xmlHasNsProp(node, BAD_CAST name.second.c_str(),
                                          namespace_uri == nullptr ? nullptr : namespace_uri->href);
        if (attribute == nullptr) {
            throw std::runtime_error("the attribute " + mutation.name + " is not there");
        }
        xmlRemoveProp(attribute);
        return;
    }
    case XmlMutation::Action::SET_TEXT:
        xmlNodeSetContent(node, BAD_CAST mutation.value.c_str());
        return;
    case XmlMutation::Action::APPEND_TEXT: {
        xmlNode *text = xmlNewDocText(node->doc, BAD_CAST mutation.value.c_str());
        if (text == nullptr || xmlAddChild(node, text) == nullptr) {
            throw std::runtime_error("cannot append text to an element");
        }
        return;
    }
    case XmlMutation::Action::SET_LOCAL_NAME:
        xmlNodeSetName(node, BAD_CAST mutation.name.c_str());
        return;
    case XmlMutation::Action::DUPLICATE: {
        xmlNode *copy = xmlDocCopyNode(node, node->doc, 1);
        if (copy == nullptr || xmlAddNextSibling(node, copy) == nullptr) {
            throw std::runtime_error("cannot duplicate an element");
        }
        return;
    }
    case XmlMutation::Action::INSERT_BEFORE_FRAGMENT:
        if (node->parent == nullptr) {
            throw std::runtime_error("cannot insert beside the root element");
        }
        insert_before(node, parse_fragment(node->parent, mutation.fragment));
        return;
    case XmlMutation::Action::INSERT_AFTER_FRAGMENT:
        if (node->parent == nullptr) {
            throw std::runtime_error("cannot insert beside the root element");
        }
        insert_after(node, parse_fragment(node->parent, mutation.fragment));
        return;
    case XmlMutation::Action::APPEND_FRAGMENT:
        append(node, parse_fragment(node, mutation.fragment));
        return;
    case XmlMutation::Action::REPLACE_CHILDREN_FRAGMENT: {
        xmlNode *first = parse_fragment(node, mutation.fragment);
        xmlNode *child = node->children;
        while (child != nullptr) {
            xmlNode *next = child->next;
            xml::remove_node(child);
            child = next;
        }
        append(node, first);
        return;
    }
    case XmlMutation::Action::INSERT_COMMENT_BEFORE: {
        if (node->parent == nullptr) {
            throw std::runtime_error("cannot insert beside the root element");
        }
        xmlNode *comment = xmlNewDocComment(node->doc, BAD_CAST mutation.value.c_str());
        if (comment == nullptr || xmlAddPrevSibling(node, comment) == nullptr) {
            throw std::runtime_error("cannot insert a comment");
        }
        return;
    }
    }
    throw std::runtime_error("the XML mutation action is not known");
}

bool is_white_space_text(const xmlNode *node) {
    if (node->type != XML_TEXT_NODE || node->content == nullptr) {
        return false;
    }
    for (const xmlChar *character = node->content; *character != 0; character++) {
        if (*character != ' ' && *character != '\t' && *character != '\n' && *character != '\r') {
            return false;
        }
    }
    return true;
}

void remove_white_space_text(xmlNode *node) {
    xmlNode *child = node->children;
    while (child != nullptr) {
        xmlNode *next = child->next;
        if (is_white_space_text(child)) {
            xml::remove_node(child);
        } else if (child->type == XML_ELEMENT_NODE) {
            remove_white_space_text(child);
        }
        child = next;
    }
}
} // namespace

XmlMutation xpath_remove(std::string xpath) {
    return {.action = XmlMutation::Action::REMOVE, .xpath = std::move(xpath)};
}

XmlMutation xpath_clear_children(std::string xpath) {
    return {.action = XmlMutation::Action::CLEAR_CHILDREN, .xpath = std::move(xpath)};
}

XmlMutation xpath_set_attribute(std::string xpath, std::string name, std::string value) {
    return {.action = XmlMutation::Action::SET_ATTRIBUTE,
            .xpath = std::move(xpath),
            .name = std::move(name),
            .value = std::move(value)};
}

XmlMutation xpath_remove_attribute(std::string xpath, std::string name) {
    return {.action = XmlMutation::Action::REMOVE_ATTRIBUTE,
            .xpath = std::move(xpath),
            .name = std::move(name)};
}

XmlMutation xpath_set_text(std::string xpath, std::string text) {
    return {.action = XmlMutation::Action::SET_TEXT,
            .xpath = std::move(xpath),
            .value = std::move(text)};
}

XmlMutation xpath_append_text(std::string xpath, std::string text) {
    return {.action = XmlMutation::Action::APPEND_TEXT,
            .xpath = std::move(xpath),
            .value = std::move(text)};
}

XmlMutation xpath_set_local_name(std::string xpath, std::string name) {
    return {.action = XmlMutation::Action::SET_LOCAL_NAME,
            .xpath = std::move(xpath),
            .name = std::move(name)};
}

XmlMutation xpath_duplicate(std::string xpath) {
    return {.action = XmlMutation::Action::DUPLICATE, .xpath = std::move(xpath)};
}

XmlMutation xpath_insert_before(std::string xpath, std::string_view fragment) {
    return {.action = XmlMutation::Action::INSERT_BEFORE_FRAGMENT,
            .xpath = std::move(xpath),
            .fragment = fragment};
}

XmlMutation xpath_insert_after(std::string xpath, std::string_view fragment) {
    return {.action = XmlMutation::Action::INSERT_AFTER_FRAGMENT,
            .xpath = std::move(xpath),
            .fragment = fragment};
}

XmlMutation xpath_append_fragment(std::string xpath, std::string_view fragment) {
    return {.action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = std::move(xpath),
            .fragment = fragment};
}

XmlMutation xpath_replace_with_fragment(std::string xpath, std::string_view fragment) {
    return {.action = XmlMutation::Action::REPLACE_CHILDREN_FRAGMENT,
            .xpath = std::move(xpath),
            .fragment = fragment};
}

XmlMutation xpath_insert_comment_before(std::string xpath, std::string text) {
    return {.action = XmlMutation::Action::INSERT_COMMENT_BEFORE,
            .xpath = std::move(xpath),
            .value = std::move(text)};
}

xml::Doc parse_test_xml(std::string_view xml) {
    return xml::parse(std::string(xml), MAX_MESSAGE_BYTES, Limits{});
}

xml::Doc build_test_document(const xml::Element &element) {
    return xml::build_document(element, Limits{});
}

void apply_xml_mutations(xmlDoc *document, const std::vector<XmlMutation> &mutations) {
    for (const XmlMutation &mutation : mutations) {
        apply_mutation(document, mutation);
    }
}

std::string serialize_test_xml(xmlDoc *document) {
    return serialize(document);
}

std::string serialize_test_node(xmlNode *node) {
    xmlBufferPtr buffer = xmlBufferCreate();
    if (buffer == nullptr) {
        throw std::runtime_error("cannot make an XML buffer");
    }
    const int32_t size = xmlNodeDump(buffer, node->doc, node, 0, 0);
    if (size < 0) {
        xmlBufferFree(buffer);
        throw std::runtime_error("cannot serialize an XML node");
    }
    const std::string text(reinterpret_cast<const char *>(xmlBufferContent(buffer)),
                           static_cast<size_t>(xmlBufferLength(buffer)));
    xmlBufferFree(buffer);
    return text;
}

std::string xml_element_fragment(const xml::Element &element) {
    xml::Doc document = build_test_document(element);
    return serialize_test_node(xmlDocGetRootElement(document.get()));
}

std::string compact_xml(std::string_view xml) {
    xml::Doc document = parse_test_xml(xml);
    remove_white_space_text(xmlDocGetRootElement(document.get()));
    return serialize_test_xml(document.get());
}

std::string xml_fragment_with_namespaces(const xml::Element &element,
                                         const std::vector<xml::Namespace> &namespaces) {
    const xml::Element wrapper = {
        .name = {"wrapper", ""},
        .namespaces = namespaces,
        .children = {element},
    };
    xml::Doc document = build_test_document(wrapper);
    return serialize_test_node(xmlDocGetRootElement(document.get())->children);
}

std::string xml_fragment_with_namespaces(const xml::Element &element,
                                         const std::vector<xml::Namespace> &namespaces,
                                         const std::vector<XmlMutation> &mutations) {
    const xml::Element wrapper = {
        .name = {"wrapper", ""},
        .namespaces = namespaces,
        .children = {element},
    };
    xml::Doc document = build_test_document(wrapper);
    apply_xml_mutations(document.get(), mutations);
    return serialize_test_node(xmlDocGetRootElement(document.get())->children);
}

std::string mutate_test_xml(std::string_view xml, const std::vector<XmlMutation> &mutations) {
    if (mutations.empty()) {
        return std::string(xml);
    }
    xml::Doc document = parse_test_xml(xml);
    apply_xml_mutations(document.get(), mutations);
    return serialize_test_xml(document.get());
}

bool xml_has_element(std::string_view xml, std::string_view xpath) {
    xml::Doc document = parse_test_xml(xml);
    return !evaluate(document.get(), std::string(xpath)).empty();
}
