// The parts of the strict reader of the descriptor that more than one of its files uses,
// for the files descriptor_read*.cpp only. descriptor_read.cpp tells how the reader works.
#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "descriptor_model.hpp"
#include "words.hpp"
#include "xml/names.hpp"
#include "xml/parts.hpp"
#include "xml/xml.hpp"

// The parts of an element, with a mark for each attribute that the reader took.
struct Marked {
    xml::Node element;
    xml::ElementParts parts;
    std::vector<bool> used;
    // The name of the element, for a message.
    std::string where;
    // The position of the element in the document, for an error message. It stays until
    // the last copy of this Marked is gone.
    std::shared_ptr<class XmlPath> path;
};

// The position of the element of the strict reader that is being read, as the names of the
// elements from the root, each with its namespace. The nested readers push and pop it.
class XmlPath {
  public:
    explicit XmlPath(xml::Node element);
    ~XmlPath();
    XmlPath(const XmlPath &) = delete;
    XmlPath &operator=(const XmlPath &) = delete;

  private:
    std::string previous;
};

// The path of the element that the reader is at, or "" outside the reader.
std::string current_xml_path();

// The children of an element in the order of the XML schema. `next` is the position of
// the first child that the reader did not take.
struct Children {
    std::vector<xml::Node> elements;
    size_t next = 0;
};

// The facts of md:Extensions of the role descriptor.
struct RoleExtensions {
    std::optional<UiInfo> ui_info;
    std::optional<DiscoHints> disco_hints;
    std::vector<Scope> scopes;
    std::vector<int64_t> discovery_indexes;
    std::vector<std::optional<bool>> discovery_defaults;
    std::vector<DiscoveryResponse> discovery_responses;
    std::optional<std::string> node_country;
    std::vector<ExtensionElement1> elements;
};

// The members of the descriptor that the two roles have, as the reader finds them. A list
// with no item is a member that is not there.
struct CommonParts {
    std::vector<DescriptorKey> keys;
    std::vector<SingleLogoutService> single_logout_services;
    std::vector<Uri> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::vector<ExtensionElement1> role_extensions;
    std::optional<Organization> organization;
    std::vector<Contact> contacts;
    std::optional<Registration> registration;
    std::vector<DescriptorAttribute> entity_attributes;
    std::vector<DigestMethod> digest_methods;
    std::vector<SigningMethodSupport> signing_methods;
    std::vector<ExtensionElement1> entity_extensions;
};

// ---- Errors ----

// The error of a code of the reader: "01" is descriptor-XML-01.
DescriptorError xml_error(const std::string &number, const std::string &message);

// The text that names an element in the XML path of an error:
// "{urn:oasis:names:tc:SAML:2.0:metadata}KeyDescriptor".
std::string name_text(const xml::Name &name);

// The text that names an element or an attribute in a message, with the prefix that the
// specifications use: "md:KeyDescriptor", "index". A namespace with no such prefix gives
// the form of name_text.
std::string display_name(const xml::Name &name);

// ---- The parts of one element ----

// The parts of an element. Throws descriptor-XML-14 for a processing instruction, and
// descriptor-XML-01 for a child of another kind.
Marked marked_parts(xml::Node element);

// The value of an attribute, and a mark on it. Nothing if the element does not have it.
std::optional<std::string> take(Marked &marked, const xml::Name &name);

// An attribute that is necessary. A descriptor with no such value breaks the schema.
std::string take_necessary(Marked &marked, const xml::Name &name);

// Throws for an attribute with no mark: descriptor-XML-08 for an attribute of the XML
// namespace, descriptor-XML-01 for each other one.
void expect_all_taken(const Marked &marked);

// True if the text has no character that is not white space.
bool is_white_space_only(std::string_view text);

// Throws descriptor-XML-01 if an element with child elements only has text.
void expect_no_text(const Marked &marked);

// The text of an element that has only text, as the XML has it.
std::string only_text(const Marked &marked);

// ---- The values of attributes and elements ----
//
// Each function reads a value from where it is, and its error names that place: the
// attribute and its element, or the element. The kinds of value:
//   exact      xs:string that is necessary: not empty, and no white space at its ends. The
//              reader changes no text (descriptor-XML-06).
//   collapsed  a type that XML Schema collapses (xs:anyURI, a word of a list): white space
//              at its ends is not part of the value. It is not empty (descriptor-XML-06).
//   number     "0", or a digit that is not "0" and more digits; no sign (descriptor-XML-07).
//              A number of more than 9 digits is out of each range of the schema
//              (descriptor-XML-16).
//   boolean    xs:boolean: true, false, 1 or 0, with white space around it
//              (descriptor-XML-07).
//   time       the form 2026-12-06T10:00:00Z (descriptor-XML-07).
// A necessary attribute that is not there breaks the schema (descriptor-XML-16). An
// optional one gives nothing. Each attribute that the function reads gets a mark.

std::string take_exact(Marked &marked, const xml::Name &name);
std::optional<std::string> take_optional_exact(Marked &marked, const xml::Name &name);
std::string take_collapsed(Marked &marked, const xml::Name &name);
std::optional<std::string> take_optional_collapsed(Marked &marked, const xml::Name &name);
int64_t take_number(Marked &marked, const xml::Name &name);
std::optional<int64_t> take_optional_number(Marked &marked, const xml::Name &name);
std::optional<bool> take_optional_boolean(Marked &marked, const xml::Name &name);
std::optional<std::string> take_optional_time(Marked &marked, const xml::Name &name);

// The text of an element that has only text.
std::string exact_text(const Marked &marked);
std::string collapsed_text(const Marked &marked);

// The text of an element that has text and no attribute.
std::string exact_element_text(xml::Node element);
std::string collapsed_element_text(xml::Node element);

// xml:lang where it is necessary (descriptor-XML-08).
std::string take_lang(Marked &marked);

// True if the next child has the name `name`.
bool next_is(const Children &children, const xml::Name &name);

// The next child, and a move to the child after it.
xml::Node take_child(Children &children);

// Throws descriptor-XML-01 for a child that the reader did not take: it has no member in
// the model, or it is not at its place in the order of the XML schema.
void expect_all_children_taken(const Children &children, const std::string &where);

// An element that has text and no attribute.
std::string plain_text_element(xml::Node element);

// ---- The shapes ----

// An element with xml:lang and a necessary xs:string text, such as md:OrganizationName.
LocalizedText localized_text(xml::Node element);

// An element with xml:lang and a necessary URL as its text, such as md:OrganizationURL.
LocalizedUrl localized_url(xml::Node element);

// A saml:Attribute with its saml:AttributeValue children.
DescriptorAttribute read_attribute(xml::Node element);

// A saml:Attribute of `attributes` of an identity provider: the values are optional.
AttributeDeclaration read_attribute_declaration(xml::Node element);

// An md:RequestedAttribute of md:AttributeConsumingService.
RequestedAttribute read_requested_attribute(xml::Node element);

// ---- md:Extensions and the role descriptor ----

// An extension element with no type, with all its levels. `count` is the number of
// elements of the list in all its levels.
ExtensionElement1 read_extension_element_1(xml::Node element, size_t &count);

// The facts of md:Extensions of the role descriptor. `role` tells which children the
// element can have.
RoleExtensions read_role_extensions(xml::Node element, Role role);

// The role descriptor. Its parts that the two roles have go to `common`.
SamlForm read_role(xml::Node element, CommonParts &common);
