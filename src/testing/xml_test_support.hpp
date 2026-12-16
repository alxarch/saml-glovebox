// XML test documents from embedded fixtures and XPath mutations. A test case names a base
// XML fixture and a list of mutations; the helper parses the fixture, applies each mutation
// with libxml2 XPath, and serializes the result. Every XPath must match exactly one element
// and every fragment must parse in its context: a broken mutation fails the test instead of
// silently testing the base document.
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "../xml/doc.hpp"
#include "../xml/writer.hpp"

// One change of an XML test document. The fields that an action does not use are empty.
struct XmlMutation {
    enum class Action {
        REMOVE,
        CLEAR_CHILDREN,
        SET_ATTRIBUTE,
        REMOVE_ATTRIBUTE,
        SET_TEXT,
        APPEND_TEXT,
        SET_LOCAL_NAME,
        DUPLICATE,
        INSERT_BEFORE_FRAGMENT,
        INSERT_AFTER_FRAGMENT,
        APPEND_FRAGMENT,
        REPLACE_CHILDREN_FRAGMENT,
        INSERT_COMMENT_BEFORE,
    };
    Action action;
    std::string xpath;
    std::string name;
    std::string value;
    std::string_view fragment;
};

// The mutations. Names and values that are not XML fragments are ordinary text; fragments
// come from embedded fixtures.
XmlMutation xpath_remove(std::string xpath);
XmlMutation xpath_clear_children(std::string xpath);
XmlMutation xpath_set_attribute(std::string xpath, std::string name, std::string value);
XmlMutation xpath_remove_attribute(std::string xpath, std::string name);
XmlMutation xpath_set_text(std::string xpath, std::string text);
XmlMutation xpath_append_text(std::string xpath, std::string text);
XmlMutation xpath_set_local_name(std::string xpath, std::string name);
XmlMutation xpath_duplicate(std::string xpath);
XmlMutation xpath_insert_before(std::string xpath, std::string_view fragment);
XmlMutation xpath_insert_after(std::string xpath, std::string_view fragment);
XmlMutation xpath_append_fragment(std::string xpath, std::string_view fragment);
XmlMutation xpath_replace_with_fragment(std::string xpath, std::string_view fragment);
XmlMutation xpath_insert_comment_before(std::string xpath, std::string text);

// Parses a fixture with the rules of an incoming message. The test document must be valid
// XML with the namespaces that its expressions use.
xml::Doc parse_test_xml(std::string_view xml);
xml::Doc build_test_document(const xml::Element &element);
void apply_xml_mutations(xmlDoc *document, const std::vector<XmlMutation> &mutations);
std::string serialize_test_xml(xmlDoc *document);
std::string serialize_test_node(xmlNode *node);
std::string xml_element_fragment(const xml::Element &element);
// The XML with the white-space-only text nodes removed. A formatted fixture file keeps its
// readable layout, and a test of signed bytes uses the same XML as the compact signature.
std::string compact_xml(std::string_view xml);
// The fragment of `element`, without namespace declarations on the element itself. The
// namespaces are declared on a wrapper around the element, as they are in the document
// where the fragment is inserted.
std::string xml_fragment_with_namespaces(const xml::Element &element,
                                         const std::vector<xml::Namespace> &namespaces);
std::string xml_fragment_with_namespaces(const xml::Element &element,
                                         const std::vector<xml::Namespace> &namespaces,
                                         const std::vector<XmlMutation> &mutations);
// The base bytes unchanged when there is no mutation, so a fixture with no change keeps its
// exact bytes.
std::string mutate_test_xml(std::string_view xml, const std::vector<XmlMutation> &mutations);
// True if the XPath selects at least one element of the document.
bool xml_has_element(std::string_view xml, std::string_view xpath);
