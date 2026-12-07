// The strict reader of the descriptor: read_descriptor of descriptor_xml.hpp.
// SPECIFICATION.md, section 13.1.5, rule 3.
//
// The reader uses each node of the document. For each element it takes the parts
// (xml::element_parts): each attribute is marked when the reader takes it, and an attribute
// with no mark at the end refuses the document. Each child element is one that the reader
// reads, in the order of the XML schema, or the cause of a refusal. So the reader needs no
// list of the things that it does not know: a construct that a later standard adds is
// refused, and never lost.
#include <cstdint>
#include <set>

#include "base64.hpp"
#include "descriptor.hpp"
#include "descriptor_rules.hpp"
#include "descriptor_xml.hpp"
#include "refusal.hpp"
#include "text.hpp"
#include "xml/parts.hpp"
#include "json/descriptor.hpp"

static const char SAML_PROTOCOL[] = "urn:oasis:names:tc:SAML:2.0:protocol";
static const char DISCOVERY_BINDING[] =
    "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol";
static const char RSA_OAEP_MGF1P[] = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
static const char RSA_OAEP[] = "http://www.w3.org/2009/xmlenc11#rsa-oaep";

// The limits of extension elements: SPECIFICATION.md, section 13.1.4.
static const int64_t MAX_EXTENSION_LEVELS = 4;
static const size_t MAX_EXTENSION_CHILDREN = 32;
static const size_t MAX_EXTENSION_ATTRIBUTES = 16;
static const size_t MAX_EXTENSION_VALUE_CHARACTERS = 4096;
static const size_t MAX_EXTENSION_NAMESPACE_CHARACTERS = 2048;
static const size_t MAX_EXTENSION_NAME_CHARACTERS = 256;
static const size_t MAX_EXTENSION_ELEMENTS = 256;

// The namespaces that the model has types for, or that are kept: an element of one of them
// is never an extension element (descriptor-XML-10).
static const std::vector<std::string_view> RESERVED_NAMESPACES = {
    "urn:oasis:names:tc:SAML:2.0:metadata",
    "urn:oasis:names:tc:SAML:2.0:assertion",
    "urn:oasis:names:tc:SAML:2.0:protocol",
    "http://www.w3.org/2000/09/xmldsig#",
    "http://www.w3.org/2009/xmldsig11#",
    "http://www.w3.org/2007/05/xmldsig-more#",
    "http://www.w3.org/2001/04/xmlenc#",
    "http://www.w3.org/2009/xmlenc11#",
    "urn:oasis:names:tc:SAML:metadata:algsupport",
    "urn:oasis:names:tc:SAML:metadata:ui",
    "urn:oasis:names:tc:SAML:metadata:attribute",
    "urn:oasis:names:tc:SAML:metadata:rpi",
    "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol",
    "urn:oasis:names:tc:SAML:profiles:SSO:request-init",
    "urn:mace:shibboleth:metadata:1.0",
    "http://eidas.europa.eu/saml-extensions",
    "http://refeds.org/metadata",
    "http://www.w3.org/2001/XMLSchema-instance",
    "http://www.w3.org/2001/XMLSchema",
    "http://www.w3.org/XML/1998/namespace",
    "http://www.w3.org/2000/xmlns/",
};

// ---- Errors ----

// The error of a code of the reader: "01" is descriptor-XML-01.
static DescriptorError xml_error(const std::string &number, const std::string &message) {
    return DescriptorError{{.code = "descriptor-XML-" + number, .pointer = "", .message = message}};
}

// The text that names an element in a message: "md:KeyDescriptor" is
// "{urn:oasis:names:tc:SAML:2.0:metadata}KeyDescriptor".
static std::string name_text(const xml::Name &name) {
    if (name.namespace_uri.empty()) {
        return std::string(name.local_name);
    }
    return "{" + std::string(name.namespace_uri) + "}" + std::string(name.local_name);
}

static bool is_reserved(std::string_view uri) {
    for (std::string_view reserved : RESERVED_NAMESPACES) {
        if (uri == reserved) {
            return true;
        }
    }
    return false;
}

// The characters of UTF-8 text: the code points, not the bytes.
static size_t character_count(std::string_view text) {
    size_t count = 0;
    for (char character : text) {
        if ((static_cast<uint8_t>(character) & 0xC0) != 0x80) {
            count = count + 1;
        }
    }
    return count;
}

// ---- The parts of one element ----

// The parts of an element, with a mark for each attribute that the reader took.
struct Marked {
    xml::Node element;
    xml::ElementParts parts;
    std::vector<bool> used;
    // The name of the element, for a message.
    std::string where;
};

// The parts of an element. Throws descriptor-XML-14 for a processing instruction, and
// descriptor-XML-01 for a child of another kind.
static Marked marked_parts(xml::Node element) {
    Marked marked = {
        .element = element,
        .parts = xml::element_parts(element),
        .where = name_text(element.name()),
    };
    marked.used.assign(marked.parts.attributes.size(), false);
    if (marked.parts.processing_instruction) {
        throw xml_error("14", "the element " + marked.where + " has a processing instruction");
    }
    if (marked.parts.other_node) {
        throw xml_error("01", "the element " + marked.where +
                                  " has a node that is not an "
                                  "element or text");
    }
    return marked;
}

// The value of an attribute, and a mark on it. Nothing if the element does not have it.
static std::optional<std::string> take(Marked &marked, const xml::Name &name) {
    for (size_t i = 0; i < marked.parts.attributes.size(); i++) {
        if (marked.parts.attributes[i].name == name) {
            marked.used[i] = true;
            return marked.parts.attributes[i].value;
        }
    }
    return std::nullopt;
}

// An attribute that is necessary. A descriptor with no such value breaks the schema.
static std::string take_necessary(Marked &marked, const xml::Name &name) {
    std::optional<std::string> value = take(marked, name);
    if (!value.has_value()) {
        throw xml_error("16",
                        "the element " + marked.where + " has no attribute " + name_text(name));
    }
    return value.value();
}

// Throws for an attribute with no mark: descriptor-XML-08 for an attribute of the XML
// namespace, descriptor-XML-01 for each other one.
static void expect_all_taken(const Marked &marked) {
    for (size_t i = 0; i < marked.parts.attributes.size(); i++) {
        if (marked.used[i]) {
            continue;
        }
        const xml::Name &name = marked.parts.attributes[i].name;
        if (name.namespace_uri == xml::NS_XML) {
            throw xml_error("08", "the element " + marked.where + " has the attribute xml:" +
                                      std::string(name.local_name) + ", which it cannot have");
        }
        throw xml_error("01", "the element " + marked.where + " has the attribute " +
                                  name_text(name) + ", which the descriptor cannot hold");
    }
}

static bool is_white_space_only(std::string_view text) {
    return trim(text).empty();
}

// Throws descriptor-XML-01 if an element with child elements only has text.
static void expect_no_text(const Marked &marked) {
    if (!is_white_space_only(marked.parts.text)) {
        throw xml_error("01", "the element " + marked.where +
                                  " has text, which the descriptor "
                                  "cannot hold");
    }
}

// The text of an element that has only text, as the XML has it.
static std::string only_text(const Marked &marked) {
    if (!marked.parts.elements.empty()) {
        throw xml_error("01", "the element " + marked.where +
                                  " has a child element, which the "
                                  "descriptor cannot hold");
    }
    return marked.parts.text;
}

// A text of the type xs:string that is necessary: not empty, and no white space at its
// ends. The reader changes no text (descriptor-XML-06).
static std::string exact_text(const std::string &text, const std::string &where) {
    if (text.empty()) {
        throw xml_error("06", "the text of " + where + " is empty");
    }
    if (trim(text).size() != text.size()) {
        throw xml_error("06", "the text of " + where + " has white space at its start or end");
    }
    return text;
}

// A value of a type that XML Schema collapses (xs:anyURI, a word of a list): white space
// at its ends is not part of the value.
static std::string collapsed_text(const std::string &text, const std::string &where) {
    std::string value(trim(text));
    if (value.empty()) {
        throw xml_error("06", "the value of " + where + " is empty");
    }
    return value;
}

// The value of a type that XML Schema collapses, with no check: for .transform().
static std::string collapsed_text_of(const std::string &text) {
    return std::string(trim(text));
}

// xs:boolean: true, false, 1 or 0, with white space around it (descriptor-XML-07).
static bool read_boolean(const std::string &text, const std::string &where) {
    std::string_view value = trim(text);
    if (value == "true" || value == "1") {
        return true;
    }
    if (value == "false" || value == "0") {
        return false;
    }
    throw xml_error("07", "the value of " + where + " is not true, false, 1 or 0");
}

// xs:boolean of an attribute, for .transform().
static bool read_boolean_value(const std::string &text) {
    return read_boolean(text, "a flag of the role descriptor");
}

// A number: "0", or a digit that is not "0" and more digits; no sign
// (descriptor-XML-07). A number of more than 9 digits is out of each range of the schema.
static int64_t read_number(const std::string &text, const std::string &where) {
    std::string value(trim(text));
    bool digits = !value.empty() && value.find_first_not_of("0123456789") == std::string::npos;
    if (!digits || (value.size() > 1 && value[0] == '0')) {
        throw xml_error("07", "the value of " + where + " is not a number");
    }
    if (value.size() > 9) {
        throw xml_error("16", "the value of " + where + " is out of range");
    }
    return std::stoll(value);
}

// A time in the form 2026-12-06T10:00:00Z (descriptor-XML-07).
static std::string read_time(const std::string &text, const std::string &where) {
    std::string value(trim(text));
    std::string_view form = "0000-00-00T00:00:00Z";
    bool correct = value.size() == form.size();
    for (size_t i = 0; correct && i < form.size(); i++) {
        if (form[i] == '0') {
            correct = value[i] >= '0' && value[i] <= '9';
        } else {
            correct = value[i] == form[i];
        }
    }
    if (!correct) {
        throw xml_error("07", "the time of " + where +
                                  " does not have the form "
                                  "2026-12-06T10:00:00Z");
    }
    return value;
}

// xml:lang where it is necessary (descriptor-XML-08).
static std::string take_lang(Marked &marked) {
    std::optional<std::string> lang = take(marked, xml::XML.lang);
    if (!lang.has_value() || lang.value().empty()) {
        throw xml_error("08", "the element " + marked.where + " has no xml:lang");
    }
    return lang.value();
}

// The children of an element in the order of the XML schema. `next` is the position of
// the first child that the reader did not take.
struct Children {
    std::vector<xml::Node> elements;
    size_t next = 0;
};

// True if the next child has the name `name`.
static bool next_is(const Children &children, const xml::Name &name) {
    return children.next < children.elements.size() &&
           children.elements[children.next].name() == name;
}

// The next child, and a move to the child after it.
static xml::Node take_child(Children &children) {
    xml::Node child = children.elements[children.next];
    children.next = children.next + 1;
    return child;
}

// Throws descriptor-XML-01 for a child that the reader did not take: it has no member in
// the model, or it is not at its place in the order of the XML schema.
static void expect_all_children_taken(const Children &children, const std::string &where) {
    if (children.next < children.elements.size()) {
        throw xml_error("01", "the element " + where + " has the child " +
                                  name_text(children.elements[children.next].name()) +
                                  ", which the descriptor cannot hold at its place");
    }
}

// An element that has text and no attribute.
static std::string plain_text_element(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    return only_text(marked);
}

// ---- The shapes ----

static LocalizedText localized_text(xml::Node element) {
    Marked marked = marked_parts(element);
    std::string lang = take_lang(marked);
    expect_all_taken(marked);
    return {.lang = lang, .text = exact_text(only_text(marked), marked.where)};
}

static LocalizedUrl localized_url(xml::Node element) {
    Marked marked = marked_parts(element);
    std::string lang = take_lang(marked);
    expect_all_taken(marked);
    return {.lang = lang, .url = collapsed_text(only_text(marked), marked.where)};
}

static DescriptorAttributeValue attribute_value(xml::Node element) {
    Marked marked = marked_parts(element);
    if (!marked.parts.elements.empty()) {
        throw xml_error("15", "a saml:AttributeValue has a child element");
    }
    if (take(marked, xml::XSI.nil).has_value()) {
        throw xml_error("15", "a saml:AttributeValue has xsi:nil");
    }
    std::optional<std::string> type = take(marked, xml::XSI.type);
    expect_all_taken(marked);
    std::string text = marked.parts.text;
    if (trim(text).size() != text.size()) {
        throw xml_error("06", "the text of a saml:AttributeValue has white space at its start "
                              "or end");
    }
    if (!type.has_value()) {
        return TextValue{.text = text};
    }
    std::string qname(trim(type.value()));
    size_t colon = qname.find(':');
    std::string prefix;
    std::string local = qname;
    if (colon != std::string::npos) {
        prefix = qname.substr(0, colon);
        local = qname.substr(colon + 1);
    }
    std::optional<std::string> uri = xml::prefix_namespace(element, prefix);
    std::optional<XsiType> xsi_type = xsi_type_from_name(local);
    if (uri != xml::NS_XS || !xsi_type.has_value()) {
        throw xml_error("15", "a saml:AttributeValue has an xsi:type that the descriptor does "
                              "not have");
    }
    return TypedTextValue{
        .xsi_type = {.namespace_uri = XsiNamespace::XML_SCHEMA, .name = xsi_type.value()},
        .text = text,
    };
}

// A value of an anyURI attribute that the element can have: white space at its ends is
// not part of the value.
static std::optional<std::string> take_uri(Marked &marked, const xml::Name &name) {
    std::optional<std::string> value = take(marked, name);
    if (!value.has_value()) {
        return std::nullopt;
    }
    return collapsed_text(value.value(), marked.where + " " + name_text(name));
}

// A value of an xs:string attribute that the element can have.
static std::optional<std::string> take_string(Marked &marked, const xml::Name &name) {
    std::optional<std::string> value = take(marked, name);
    if (!value.has_value()) {
        return std::nullopt;
    }
    return exact_text(value.value(), marked.where + " " + name_text(name));
}

static std::vector<DescriptorAttributeValue> attribute_values(const Marked &marked) {
    std::vector<DescriptorAttributeValue> values;
    for (xml::Node child : marked.parts.elements) {
        if (child.name() != xml::SAML.AttributeValue) {
            throw xml_error("01", "the element " + marked.where + " has the child " +
                                      name_text(child.name()) +
                                      ", which the descriptor cannot hold");
        }
        values.push_back(attribute_value(child));
    }
    return values;
}

static DescriptorAttribute read_attribute(xml::Node element) {
    Marked marked = marked_parts(element);
    DescriptorAttribute result = {
        .name = exact_text(take_necessary(marked, {"Name"}), "the Name of saml:Attribute"),
        .name_format = take_uri(marked, {"NameFormat"}),
        .friendly_name = take_string(marked, {"FriendlyName"}),
    };
    expect_all_taken(marked);
    expect_no_text(marked);
    result.values = attribute_values(marked);
    return result;
}

// A saml:Attribute of `attributes` of an identity provider: the values are optional.
static AttributeDeclaration read_attribute_declaration(xml::Node element) {
    DescriptorAttribute attribute = read_attribute(element);
    AttributeDeclaration result = {
        .name = attribute.name,
        .name_format = attribute.name_format,
        .friendly_name = attribute.friendly_name,
    };
    if (!attribute.values.empty()) {
        result.values = attribute.values;
    }
    return result;
}

static RequestedAttribute read_requested_attribute(xml::Node element) {
    Marked marked = marked_parts(element);
    RequestedAttribute result = {
        .name = exact_text(take_necessary(marked, {"Name"}), "the Name of md:RequestedAttribute"),
        .name_format = take_uri(marked, {"NameFormat"}),
        .friendly_name = take_string(marked, {"FriendlyName"}),
    };
    std::optional<std::string> required = take(marked, {"isRequired"});
    if (required.has_value()) {
        result.is_required = read_boolean(required.value(), "isRequired");
    }
    expect_all_taken(marked);
    expect_no_text(marked);
    std::vector<DescriptorAttributeValue> values = attribute_values(marked);
    if (!values.empty()) {
        result.values = values;
    }
    return result;
}

// The default index of an indexed list (SAML Metadata 2.2.3): the first item with
// isDefault true; else the first one with no isDefault; else the first one. Two items with
// isDefault true are refused (descriptor-XML-09).
static int64_t default_index(const std::vector<int64_t> &indexes,
                             const std::vector<std::optional<bool>> &defaults,
                             const std::string &where) {
    std::optional<int64_t> marked_true;
    std::optional<int64_t> no_attribute;
    for (size_t i = 0; i < indexes.size(); i++) {
        if (defaults[i] == true) {
            if (marked_true.has_value()) {
                throw xml_error("09", "two items of " + where + " have isDefault true");
            }
            marked_true = indexes[i];
        }
        if (!defaults[i].has_value() && !no_attribute.has_value()) {
            no_attribute = indexes[i];
        }
    }
    if (marked_true.has_value()) {
        return marked_true.value();
    }
    if (no_attribute.has_value()) {
        return no_attribute.value();
    }
    return indexes[0];
}

static std::optional<bool> take_is_default(Marked &marked) {
    std::optional<std::string> value = take(marked, {"isDefault"});
    if (!value.has_value()) {
        return std::nullopt;
    }
    return read_boolean(value.value(), "isDefault");
}

// The binding of an endpoint of SAML: post or redirect (descriptor-XML-04).
static Binding read_binding(Marked &marked) {
    std::string uri = collapsed_text(take_necessary(marked, {"Binding"}), "Binding");
    std::optional<Binding> binding = binding_from_uri(uri);
    if (!binding.has_value()) {
        throw xml_error("04", "the element " + marked.where + " has the binding " + uri +
                                  ", which the descriptor does not have");
    }
    return binding.value();
}

// ---- Keys ----

// The certificate of an md:KeyDescriptor: ds:KeyInfo with exactly one ds:X509Data with
// exactly one ds:X509Certificate (descriptor-XML-05).
static std::string read_key_info(xml::Node key_info) {
    Marked info = marked_parts(key_info);
    if (!info.parts.attributes.empty() || info.parts.elements.size() != 1 ||
        info.parts.elements[0].name() != xml::DSIG.X509Data) {
        throw xml_error("05", "a ds:KeyInfo is not exactly one ds:X509Data");
    }
    expect_no_text(info);
    Marked data = marked_parts(info.parts.elements[0]);
    if (!data.parts.attributes.empty() || data.parts.elements.size() != 1 ||
        data.parts.elements[0].name() != xml::DSIG.X509Certificate) {
        throw xml_error("05", "a ds:X509Data is not exactly one ds:X509Certificate");
    }
    expect_no_text(data);
    Marked certificate = marked_parts(data.parts.elements[0]);
    if (!certificate.parts.attributes.empty()) {
        throw xml_error("05", "a ds:X509Certificate has an attribute");
    }
    std::string base64;
    for (char character : only_text(certificate)) {
        if (!is_white_space(character)) {
            base64 += character;
        }
    }
    std::optional<std::string> der = decode_base64(base64);
    if (!der.has_value()) {
        throw xml_error("05", "a ds:X509Certificate is not base64 text");
    }
    try {
        certificate_from_der(der.value());
    } catch (const Refusal &) {
        throw xml_error("05", "a ds:X509Certificate is not one X.509 certificate");
    }
    return base64;
}

// The algorithm of an md:EncryptionMethod. A method for the data goes to `content`, a
// method for the key to `transport`. xmlenc11#rsa-oaep must name SHA-256 and MGF1 with
// SHA-256: that is rsa-oaep-sha256.
static void read_encryption_method(xml::Node element, std::vector<EncryptionMethod> &content,
                                   std::vector<KeyTransportAlgorithm> &transport) {
    Marked marked = marked_parts(element);
    std::string algorithm = collapsed_text(take_necessary(marked, {"Algorithm"}), "Algorithm");
    expect_all_taken(marked);
    expect_no_text(marked);
    std::optional<EncryptionMethod> data = encryption_method_from_uri(algorithm);
    if (data.has_value() && marked.parts.elements.empty()) {
        content.push_back(data.value());
        return;
    }
    if (algorithm == RSA_OAEP_MGF1P && marked.parts.elements.empty()) {
        transport.push_back(KeyTransportAlgorithm::RSA_OAEP_MGF1P);
        return;
    }
    if (algorithm == RSA_OAEP && marked.parts.elements.size() == 2) {
        Marked digest = marked_parts(marked.parts.elements[0]);
        Marked mgf = marked_parts(marked.parts.elements[1]);
        bool sha256 = digest.element.name() == xml::DSIG.DigestMethod &&
                      take(digest, {"Algorithm"}).transform(collapsed_text_of) ==
                          std::string(digest_method_uri(DigestMethod::SHA256)) &&
                      mgf.element.name() == xml::XENC11.MGF &&
                      take(mgf, {"Algorithm"}).transform(collapsed_text_of) ==
                          std::string(mgf_method_uri(MGFMethod::SHA256));
        if (sha256) {
            expect_all_taken(digest);
            expect_all_taken(mgf);
            expect_no_text(digest);
            expect_no_text(mgf);
            if (digest.parts.elements.empty() && mgf.parts.elements.empty()) {
                transport.push_back(KeyTransportAlgorithm::RSA_OAEP_SHA256);
                return;
            }
        }
    }
    throw xml_error("01", "an md:EncryptionMethod has an algorithm or a form that the "
                          "descriptor does not have");
}

static DescriptorKey read_key_descriptor(xml::Node element) {
    Marked marked = marked_parts(element);
    std::optional<std::string> use = take(marked, {"use"}).transform(collapsed_text_of);
    expect_all_taken(marked);
    expect_no_text(marked);
    Children children = {.elements = marked.parts.elements};
    if (!next_is(children, xml::DSIG.KeyInfo)) {
        throw xml_error("05", "an md:KeyDescriptor has no ds:KeyInfo");
    }
    CertificateInline certificate = {.der_base64 = read_key_info(take_child(children))};
    std::vector<EncryptionMethod> content;
    std::vector<KeyTransportAlgorithm> transport;
    while (next_is(children, xml::MD.EncryptionMethod)) {
        read_encryption_method(take_child(children), content, transport);
    }
    expect_all_children_taken(children, marked.where);
    if (use == "signing") {
        if (!content.empty() || !transport.empty()) {
            throw xml_error("01", "a signing md:KeyDescriptor has md:EncryptionMethod");
        }
        return SigningKey{.certificate = certificate};
    }
    std::optional<std::vector<EncryptionMethod>> content_methods;
    if (!content.empty()) {
        content_methods = content;
    }
    std::optional<std::vector<KeyTransportAlgorithm>> transport_methods;
    if (!transport.empty()) {
        transport_methods = transport;
    }
    if (use == "encryption") {
        return EncryptionKey{
            .certificate = certificate,
            .content_encryption_methods = content_methods,
            .key_transport_methods = transport_methods,
        };
    }
    if (use.has_value()) {
        throw xml_error("01", "an md:KeyDescriptor has a use that is not signing or encryption");
    }
    return SigningAndEncryptionKey{
        .certificate = certificate,
        .content_encryption_methods = content_methods,
        .key_transport_methods = transport_methods,
    };
}

// ---- Extension elements ----

// Throws descriptor-XML-12 if a value has the form of a QName with a prefix that is in
// scope at the element: the JSON has no prefixes, so it cannot hold such a value.
static void expect_no_qname(xml::Node element, const std::string &value) {
    std::string core(trim(value));
    size_t colon = core.find(':');
    if (colon == std::string::npos || colon == 0) {
        return;
    }
    std::string prefix = core.substr(0, colon);
    if (prefix.find_first_of(" \t\r\n") != std::string::npos) {
        return;
    }
    if (xml::prefix_namespace(element, prefix).has_value()) {
        throw xml_error("12", "a value of an extension element has the form of a QName with "
                              "the prefix " +
                                  prefix);
    }
}

static void expect_extension_value(xml::Node element, const std::string &value) {
    if (character_count(value) > MAX_EXTENSION_VALUE_CHARACTERS) {
        throw xml_error("13", "a value of an extension element is more than 4096 characters");
    }
    expect_no_qname(element, value);
}

// The parts of an extension element that each level has: the name, the attributes, and
// the content (child elements, or text).
struct ExtensionParts {
    std::string namespace_uri;
    std::string name;
    std::optional<ExtensionAttributes> attributes;
    std::vector<xml::Node> elements;
    std::string text;
};

// The parts of an extension element at `level` (1 to 4). `count` is the number of elements
// of the list in all its levels.
static ExtensionParts read_extension_parts(xml::Node element, int64_t level, size_t &count) {
    count = count + 1;
    if (level > MAX_EXTENSION_LEVELS || count > MAX_EXTENSION_ELEMENTS) {
        throw xml_error("13", "an extension is more than 4 levels or 256 elements");
    }
    xml::Name name = element.name();
    if (name.namespace_uri.empty()) {
        throw xml_error("01", "an extension element has no namespace");
    }
    if (is_reserved(name.namespace_uri)) {
        throw xml_error("10", "the element " + name_text(name) +
                                  " is in a namespace that the descriptor reserves");
    }
    if (character_count(name.namespace_uri) > MAX_EXTENSION_NAMESPACE_CHARACTERS ||
        character_count(name.local_name) > MAX_EXTENSION_NAME_CHARACTERS) {
        throw xml_error("13", "the name of an extension element is too long");
    }
    Marked marked = marked_parts(element);
    ExtensionParts result = {
        .namespace_uri = std::string(name.namespace_uri),
        .name = std::string(name.local_name),
        .elements = marked.parts.elements,
    };
    if (marked.parts.attributes.size() > MAX_EXTENSION_ATTRIBUTES) {
        throw xml_error("13", "an extension element has more than 16 attributes");
    }
    ExtensionAttributes attributes;
    for (const xml::AttributeItem &attribute : marked.parts.attributes) {
        std::string member = std::string(attribute.name.local_name);
        if (attribute.name.namespace_uri == xml::NS_XML) {
            if (attribute.name.local_name != "lang") {
                throw xml_error("08", "an extension element has xml:" +
                                          std::string(attribute.name.local_name));
            }
            member = name_text(attribute.name);
        } else if (!attribute.name.namespace_uri.empty()) {
            if (is_reserved(attribute.name.namespace_uri)) {
                throw xml_error("10", "an extension element has an attribute of a namespace "
                                      "that the descriptor reserves");
            }
            member = name_text(attribute.name);
        }
        expect_extension_value(element, attribute.value);
        attributes[member] = attribute.value;
    }
    if (!attributes.empty()) {
        result.attributes = attributes;
    }
    if (!marked.parts.elements.empty()) {
        if (!is_white_space_only(marked.parts.text)) {
            throw xml_error("11", "an extension element has text and child elements together");
        }
        if (marked.parts.elements.size() > MAX_EXTENSION_CHILDREN) {
            throw xml_error("13", "an extension element has more than 32 child elements");
        }
    } else if (!marked.parts.text.empty()) {
        expect_extension_value(element, marked.parts.text);
        result.text = marked.parts.text;
    }
    return result;
}

// One function for each level of the extension element: the schema has four levels. A
// child element of the level 4 is refused (descriptor-XML-13).
static ExtensionElement4 read_extension_element_4(xml::Node element, size_t &count) {
    ExtensionParts parts = read_extension_parts(element, 4, count);
    if (!parts.elements.empty()) {
        read_extension_parts(parts.elements[0], 5, count);
    }
    if (!parts.text.empty()) {
        return ExtensionLeafText{
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
            .text = parts.text,
        };
    }
    return ExtensionLeafEmpty{
        .namespace_uri = parts.namespace_uri,
        .name = parts.name,
        .attributes = parts.attributes,
    };
}

static ExtensionElement3 read_extension_element_3(xml::Node element, size_t &count) {
    ExtensionParts parts = read_extension_parts(element, 3, count);
    if (!parts.elements.empty()) {
        ExtensionElements3 result = {
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
        };
        for (xml::Node child : parts.elements) {
            result.elements.push_back(read_extension_element_4(child, count));
        }
        return result;
    }
    if (!parts.text.empty()) {
        return ExtensionText{
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
            .text = parts.text,
        };
    }
    return ExtensionEmpty{
        .namespace_uri = parts.namespace_uri,
        .name = parts.name,
        .attributes = parts.attributes,
    };
}

static ExtensionElement2 read_extension_element_2(xml::Node element, size_t &count) {
    ExtensionParts parts = read_extension_parts(element, 2, count);
    if (!parts.elements.empty()) {
        ExtensionElements2 result = {
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
        };
        for (xml::Node child : parts.elements) {
            result.elements.push_back(read_extension_element_3(child, count));
        }
        return result;
    }
    if (!parts.text.empty()) {
        return ExtensionText{
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
            .text = parts.text,
        };
    }
    return ExtensionEmpty{
        .namespace_uri = parts.namespace_uri,
        .name = parts.name,
        .attributes = parts.attributes,
    };
}

static ExtensionElement1 read_extension_element_1(xml::Node element, size_t &count) {
    ExtensionParts parts = read_extension_parts(element, 1, count);
    if (!parts.elements.empty()) {
        ExtensionElements1 result = {
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
        };
        for (xml::Node child : parts.elements) {
            result.elements.push_back(read_extension_element_2(child, count));
        }
        return result;
    }
    if (!parts.text.empty()) {
        return ExtensionText{
            .namespace_uri = parts.namespace_uri,
            .name = parts.name,
            .attributes = parts.attributes,
            .text = parts.text,
        };
    }
    return ExtensionEmpty{
        .namespace_uri = parts.namespace_uri,
        .name = parts.name,
        .attributes = parts.attributes,
    };
}

// ---- mdui ----

static Keywords read_keywords(xml::Node element) {
    Marked marked = marked_parts(element);
    Keywords keywords = {.lang = take_lang(marked)};
    expect_all_taken(marked);
    for (const std::string &word : split_words(only_text(marked))) {
        std::string keyword;
        for (char character : word) {
            if (character == '+') {
                keyword += ' ';
            } else {
                keyword += character;
            }
        }
        keywords.words.push_back(keyword);
    }
    if (keywords.words.empty()) {
        throw xml_error("06", "an mdui:Keywords has no keyword");
    }
    return keywords;
}

static Logo read_logo(xml::Node element) {
    Marked marked = marked_parts(element);
    Logo logo = {
        .width_pixels = read_number(take_necessary(marked, {"width"}), "width"),
        .height_pixels = read_number(take_necessary(marked, {"height"}), "height"),
        .lang = take(marked, xml::XML.lang),
    };
    if (logo.lang == "") {
        throw xml_error("08", "an mdui:Logo has an empty xml:lang");
    }
    expect_all_taken(marked);
    logo.url = collapsed_text(only_text(marked), marked.where);
    return logo;
}

static UiInfo read_ui_info(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    std::vector<LocalizedText> display_names;
    std::vector<LocalizedText> descriptions;
    std::vector<Keywords> keywords;
    std::vector<Logo> logos;
    std::vector<LocalizedUrl> information_urls;
    std::vector<LocalizedUrl> privacy_statement_urls;
    for (xml::Node child : marked.parts.elements) {
        xml::Name name = child.name();
        if (name == xml::MDUI.DisplayName) {
            display_names.push_back(localized_text(child));
        } else if (name == xml::MDUI.Description) {
            descriptions.push_back(localized_text(child));
        } else if (name == xml::MDUI.Keywords) {
            keywords.push_back(read_keywords(child));
        } else if (name == xml::MDUI.Logo) {
            logos.push_back(read_logo(child));
        } else if (name == xml::MDUI.InformationURL) {
            information_urls.push_back(localized_url(child));
        } else if (name == xml::MDUI.PrivacyStatementURL) {
            privacy_statement_urls.push_back(localized_url(child));
        } else if (is_reserved(name.namespace_uri)) {
            throw xml_error("10", "mdui:UIInfo has the element " + name_text(name) +
                                      ", which the descriptor has no type for");
        } else {
            throw xml_error("01", "mdui:UIInfo has the element " + name_text(name) +
                                      ", which the descriptor cannot hold");
        }
    }
    UiInfo info;
    if (!display_names.empty()) {
        info.display_names = display_names;
    }
    if (!descriptions.empty()) {
        info.descriptions = descriptions;
    }
    if (!keywords.empty()) {
        info.keywords = keywords;
    }
    if (!information_urls.empty()) {
        info.information_urls = information_urls;
    }
    if (!privacy_statement_urls.empty()) {
        info.privacy_statement_urls = privacy_statement_urls;
    }
    if (!logos.empty()) {
        info.logos = logos;
    }
    return info;
}

static DiscoHints read_disco_hints(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    std::vector<std::string> ip_hints;
    std::vector<std::string> domain_hints;
    std::vector<std::string> geolocation_hints;
    for (xml::Node child : marked.parts.elements) {
        xml::Name name = child.name();
        std::string where = name_text(name);
        if (name == xml::MDUI.IPHint) {
            ip_hints.push_back(exact_text(plain_text_element(child), where));
        } else if (name == xml::MDUI.DomainHint) {
            domain_hints.push_back(exact_text(plain_text_element(child), where));
        } else if (name == xml::MDUI.GeolocationHint) {
            geolocation_hints.push_back(collapsed_text(plain_text_element(child), where));
        } else if (is_reserved(name.namespace_uri)) {
            throw xml_error("10", "mdui:DiscoHints has the element " + where +
                                      ", which the descriptor has no type for");
        } else {
            throw xml_error("01", "mdui:DiscoHints has the element " + where +
                                      ", which the descriptor cannot hold");
        }
    }
    DiscoHints hints;
    if (!ip_hints.empty()) {
        hints.ip_hints = ip_hints;
    }
    if (!domain_hints.empty()) {
        hints.domain_hints = domain_hints;
    }
    if (!geolocation_hints.empty()) {
        hints.geolocation_hints = geolocation_hints;
    }
    return hints;
}

// ---- The role descriptor ----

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

static RoleExtensions read_role_extensions(xml::Node element, Role role) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    RoleExtensions result;
    size_t count = 0;
    for (xml::Node child : marked.parts.elements) {
        xml::Name name = child.name();
        std::string where = name_text(name);
        if (name == xml::MDUI.UIInfo && !result.ui_info.has_value()) {
            result.ui_info = read_ui_info(child);
        } else if (name == xml::MDUI.DiscoHints && role == Role::IDP &&
                   !result.disco_hints.has_value()) {
            result.disco_hints = read_disco_hints(child);
        } else if (name == xml::SHIBMD.Scope && role == Role::IDP) {
            Marked scope = marked_parts(child);
            std::optional<std::string> regexp = take(scope, {"regexp"});
            expect_all_taken(scope);
            std::string text = exact_text(only_text(scope), where);
            if (regexp.has_value() && read_boolean(regexp.value(), "regexp")) {
                result.scopes.push_back(RegexpScope{.pattern = text});
            } else {
                result.scopes.push_back(LiteralScope{.value = text});
            }
        } else if (name == xml::IDPDISC.DiscoveryResponse && role == Role::SP) {
            Marked response = marked_parts(child);
            std::string binding = collapsed_text(take_necessary(response, {"Binding"}), "Binding");
            if (binding != DISCOVERY_BINDING) {
                throw xml_error("04", "an idpdisc:DiscoveryResponse has the binding " + binding);
            }
            DiscoveryResponse endpoint = {
                .index = read_number(take_necessary(response, {"index"}), "index"),
                .location = collapsed_text(take_necessary(response, {"Location"}), "Location"),
            };
            result.discovery_indexes.push_back(endpoint.index);
            result.discovery_defaults.push_back(take_is_default(response));
            expect_all_taken(response);
            expect_no_text(response);
            if (!response.parts.elements.empty()) {
                throw xml_error("01", "an idpdisc:DiscoveryResponse has a child element");
            }
            result.discovery_responses.push_back(endpoint);
        } else if (name == xml::EIDAS.NodeCountry && !result.node_country.has_value()) {
            result.node_country = exact_text(plain_text_element(child), where);
        } else if (is_reserved(name.namespace_uri)) {
            throw xml_error("10", "md:Extensions of the role has the element " + where +
                                      ", which the descriptor has no type for at that place");
        } else {
            result.elements.push_back(read_extension_element_1(child, count));
        }
    }
    return result;
}

static SingleLogoutService read_single_logout_service(xml::Node element) {
    Marked marked = marked_parts(element);
    SingleLogoutService service = {
        .binding = read_binding(marked),
        .location = collapsed_text(take_necessary(marked, {"Location"}), "Location"),
        .response_location = take_uri(marked, {"ResponseLocation"}),
    };
    expect_all_taken(marked);
    expect_no_text(marked);
    if (!marked.parts.elements.empty()) {
        throw xml_error("01", "an md:SingleLogoutService has a child element");
    }
    return service;
}

static AttributeConsumingService read_attribute_consuming_service(xml::Node element,
                                                                  std::optional<bool> &is_default) {
    Marked marked = marked_parts(element);
    AttributeConsumingService service = {
        .index = read_number(take_necessary(marked, {"index"}), "index"),
    };
    is_default = take_is_default(marked);
    expect_all_taken(marked);
    expect_no_text(marked);
    Children children = {.elements = marked.parts.elements};
    while (next_is(children, xml::MD.ServiceName)) {
        service.names.push_back(localized_text(take_child(children)));
    }
    std::vector<LocalizedText> descriptions;
    while (next_is(children, xml::MD.ServiceDescription)) {
        descriptions.push_back(localized_text(take_child(children)));
    }
    if (!descriptions.empty()) {
        service.descriptions = descriptions;
    }
    while (next_is(children, xml::MD.RequestedAttribute)) {
        service.requested_attributes.push_back(read_requested_attribute(take_child(children)));
    }
    expect_all_children_taken(children, marked.where);
    return service;
}

// The members of the descriptor that the two roles have, as the reader finds them. A list
// with no item is a member that is not there.
struct CommonParts {
    std::vector<DescriptorKey> keys;
    std::vector<SingleLogoutService> single_logout_services;
    std::vector<std::string> name_id_formats;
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

// The md:AssertionConsumerService elements of a service provider (descriptor-XML-16 if
// there is none).
static AssertionConsumerServices read_assertion_consumer_services(Children &children,
                                                                  const Marked &marked) {
    AssertionConsumerServices services;
    std::vector<int64_t> indexes;
    std::vector<std::optional<bool>> defaults;
    while (next_is(children, xml::MD.AssertionConsumerService)) {
        Marked endpoint = marked_parts(take_child(children));
        if (read_binding(endpoint) != Binding::POST) {
            throw xml_error("04", "an md:AssertionConsumerService has a binding that is "
                                  "not HTTP-POST");
        }
        AssertionConsumerService service = {
            .index = read_number(take_necessary(endpoint, {"index"}), "index"),
            .binding = AssertionConsumerBinding::POST,
            .location = collapsed_text(take_necessary(endpoint, {"Location"}), "Location"),
        };
        indexes.push_back(service.index);
        defaults.push_back(take_is_default(endpoint));
        expect_all_taken(endpoint);
        expect_no_text(endpoint);
        if (!endpoint.parts.elements.empty()) {
            throw xml_error("01", "an md:AssertionConsumerService has a child element");
        }
        services.endpoints.push_back(service);
    }
    if (indexes.empty()) {
        expect_all_children_taken(children, marked.where);
        throw xml_error("16", "the md:SPSSODescriptor has no md:AssertionConsumerService");
    }
    services.default_index = default_index(indexes, defaults, "md:AssertionConsumerService");
    return services;
}

// The members of a service provider after the common children of md:SPSSODescriptor.
static SpDescriptor read_sp_role(Children &children, const Marked &marked,
                                 const RoleExtensions &extensions) {
    SpDescriptor sp;
    sp.assertion_consumer_services = read_assertion_consumer_services(children, marked);
    std::vector<int64_t> service_indexes;
    std::vector<std::optional<bool>> service_defaults;
    AttributeConsumingServices consuming;
    while (next_is(children, xml::MD.AttributeConsumingService)) {
        std::optional<bool> is_default;
        AttributeConsumingService service =
            read_attribute_consuming_service(take_child(children), is_default);
        service_indexes.push_back(service.index);
        service_defaults.push_back(is_default);
        consuming.services.push_back(service);
    }
    if (!consuming.services.empty()) {
        consuming.default_index =
            default_index(service_indexes, service_defaults, "md:AttributeConsumingService");
        sp.attribute_consuming_services = consuming;
    }
    if (!extensions.discovery_responses.empty()) {
        sp.discovery_responses = DiscoveryResponses{
            .default_index =
                default_index(extensions.discovery_indexes, extensions.discovery_defaults,
                              "idpdisc:DiscoveryResponse"),
            .endpoints = extensions.discovery_responses,
        };
    }
    if (extensions.node_country.has_value()) {
        sp.eidas = SpEidas{.node_country = extensions.node_country};
    }
    expect_all_children_taken(children, marked.where);
    return sp;
}

// The members of an identity provider after the common children of md:IDPSSODescriptor.
static IdpDescriptor read_idp_role(Children &children, const Marked &marked,
                                   const RoleExtensions &extensions) {
    IdpDescriptor idp;
    while (next_is(children, xml::MD.SingleSignOnService)) {
        Marked endpoint = marked_parts(take_child(children));
        SingleSignOnService service = {
            .binding = read_binding(endpoint),
            .location = collapsed_text(take_necessary(endpoint, {"Location"}), "Location"),
        };
        expect_all_taken(endpoint);
        expect_no_text(endpoint);
        if (!endpoint.parts.elements.empty()) {
            throw xml_error("01", "an md:SingleSignOnService has a child element");
        }
        idp.single_sign_on_services.push_back(service);
    }
    std::vector<AttributeDeclaration> attributes;
    while (next_is(children, xml::SAML.Attribute)) {
        attributes.push_back(read_attribute_declaration(take_child(children)));
    }
    if (!attributes.empty()) {
        idp.attributes = attributes;
    }
    expect_all_children_taken(children, marked.where);
    idp.disco_hints = extensions.disco_hints;
    if (!extensions.scopes.empty()) {
        idp.scopes = extensions.scopes;
    }
    if (extensions.node_country.has_value()) {
        idp.eidas = IdpEidas{.node_country = extensions.node_country.value()};
    }
    return idp;
}

// The role descriptor. Its parts that the two roles have go to `common`.
static SamlForm read_role(xml::Node element, CommonParts &common) {
    Marked marked = marked_parts(element);
    Role role = Role::IDP;
    if (element.name() == xml::MD.SPSSODescriptor) {
        role = Role::SP;
    }
    std::vector<std::string> protocols =
        split_words(take_necessary(marked, {"protocolSupportEnumeration"}));
    if (protocols != std::vector<std::string>{SAML_PROTOCOL}) {
        throw xml_error("03", "the role descriptor names a protocol other than SAML 2.0");
    }
    // The flags of the role.
    std::optional<bool> authn_requests_signed;
    std::optional<bool> want_assertions_signed;
    std::optional<bool> want_authn_requests_signed;
    switch (role) {
    case Role::SP:
        authn_requests_signed = take(marked, {"AuthnRequestsSigned"}).transform(read_boolean_value);
        want_assertions_signed =
            take(marked, {"WantAssertionsSigned"}).transform(read_boolean_value);
        break;
    case Role::IDP:
        want_authn_requests_signed =
            take(marked, {"WantAuthnRequestsSigned"}).transform(read_boolean_value);
        break;
    }
    expect_all_taken(marked);
    expect_no_text(marked);

    Children children = {.elements = marked.parts.elements};
    RoleExtensions extensions;
    if (next_is(children, xml::MD.Extensions)) {
        extensions = read_role_extensions(take_child(children), role);
    }
    while (next_is(children, xml::MD.KeyDescriptor)) {
        common.keys.push_back(read_key_descriptor(take_child(children)));
    }
    while (next_is(children, xml::MD.SingleLogoutService)) {
        common.single_logout_services.push_back(read_single_logout_service(take_child(children)));
    }
    while (next_is(children, xml::MD.NameIDFormat)) {
        common.name_id_formats.push_back(
            collapsed_text(plain_text_element(take_child(children)), "md:NameIDFormat"));
    }
    common.ui_info = extensions.ui_info;
    common.role_extensions = extensions.elements;

    switch (role) {
    case Role::SP: {
        SpDescriptor sp = read_sp_role(children, marked, extensions);
        sp.authn_requests_signed = authn_requests_signed.value_or(false);
        sp.want_assertions_signed = want_assertions_signed.value_or(false);
        return sp;
    }
    case Role::IDP: {
        IdpDescriptor idp = read_idp_role(children, marked, extensions);
        idp.want_authn_requests_signed = want_authn_requests_signed.value_or(false);
        return idp;
    }
    }
}

// ---- The entity descriptor ----

static void read_entity_extensions(xml::Node element, CommonParts &common,
                                   std::optional<SpType> &sp_type) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    size_t count = 0;
    bool registration = false;
    bool entity_attributes = false;
    for (xml::Node child : marked.parts.elements) {
        xml::Name name = child.name();
        std::string where = name_text(name);
        if (name == xml::MDRPI.RegistrationInfo && !registration) {
            registration = true;
            Marked info = marked_parts(child);
            Registration value = {
                .authority = collapsed_text(take_necessary(info, {"registrationAuthority"}),
                                            "registrationAuthority"),
            };
            std::optional<std::string> instant = take(info, {"registrationInstant"});
            if (instant.has_value()) {
                value.instant = read_time(instant.value(), "registrationInstant");
            }
            expect_all_taken(info);
            expect_no_text(info);
            std::vector<LocalizedUrl> policies;
            for (xml::Node policy : info.parts.elements) {
                if (policy.name() != xml::MDRPI.RegistrationPolicy) {
                    throw xml_error("01", "mdrpi:RegistrationInfo has the element " +
                                              name_text(policy.name()));
                }
                policies.push_back(localized_url(policy));
            }
            if (!policies.empty()) {
                value.policies = policies;
            }
            common.registration = value;
        } else if (name == xml::EIDAS.SPType && !sp_type.has_value()) {
            std::string text(trim(plain_text_element(child)));
            sp_type = sp_type_from_text(text);
            if (!sp_type.has_value()) {
                throw xml_error("16", "eidas:SPType is not public or private");
            }
        } else if (name == xml::MDATTR.EntityAttributes && !entity_attributes) {
            entity_attributes = true;
            Marked attributes = marked_parts(child);
            expect_all_taken(attributes);
            expect_no_text(attributes);
            for (xml::Node item : attributes.parts.elements) {
                if (item.name() != xml::SAML.Attribute) {
                    throw xml_error("01", "mdattr:EntityAttributes has the element " +
                                              name_text(item.name()));
                }
                common.entity_attributes.push_back(read_attribute(item));
            }
        } else if (name == xml::ALG.DigestMethod || name == xml::ALG.SigningMethod) {
            Marked method = marked_parts(child);
            std::string uri = collapsed_text(take_necessary(method, {"Algorithm"}), "Algorithm");
            if (name == xml::ALG.DigestMethod) {
                std::optional<DigestMethod> digest = digest_method_from_uri(uri);
                if (!digest.has_value()) {
                    throw xml_error("01", "alg:DigestMethod has an algorithm that the "
                                          "descriptor does not have");
                }
                common.digest_methods.push_back(digest.value());
            } else {
                std::optional<SignatureMethod> signature = signature_method_from_uri(uri);
                if (!signature.has_value()) {
                    throw xml_error("01", "alg:SigningMethod has an algorithm that the "
                                          "descriptor does not have");
                }
                SigningMethodSupport entry = {.method = signature.value()};
                std::optional<std::string> minimum = take(method, {"MinKeySize"});
                if (minimum.has_value()) {
                    entry.min_key_bits = read_number(minimum.value(), "MinKeySize");
                }
                std::optional<std::string> maximum = take(method, {"MaxKeySize"});
                if (maximum.has_value()) {
                    entry.max_key_bits = read_number(maximum.value(), "MaxKeySize");
                }
                common.signing_methods.push_back(entry);
            }
            expect_all_taken(method);
            expect_no_text(method);
            if (!method.parts.elements.empty()) {
                throw xml_error("01", "an element of algorithm support has a child element");
            }
        } else if (is_reserved(name.namespace_uri)) {
            throw xml_error("10", "md:Extensions of the entity has the element " + where +
                                      ", which the descriptor has no type for at that place");
        } else {
            common.entity_extensions.push_back(read_extension_element_1(child, count));
        }
    }
}

static Organization read_organization(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    Organization organization;
    Children children = {.elements = marked.parts.elements};
    while (next_is(children, xml::MD.OrganizationName)) {
        organization.names.push_back(localized_text(take_child(children)));
    }
    while (next_is(children, xml::MD.OrganizationDisplayName)) {
        organization.display_names.push_back(localized_text(take_child(children)));
    }
    while (next_is(children, xml::MD.OrganizationURL)) {
        organization.urls.push_back(localized_url(take_child(children)));
    }
    expect_all_children_taken(children, marked.where);
    return organization;
}

static Contact read_contact(xml::Node element) {
    Marked marked = marked_parts(element);
    std::string type = collapsed_text(take_necessary(marked, {"contactType"}), "contactType");
    std::optional<ContactType> contact_type = contact_type_from_text(type);
    if (!contact_type.has_value()) {
        throw xml_error("01", "an md:ContactPerson has the contactType " + type);
    }
    expect_all_taken(marked);
    expect_no_text(marked);
    Contact contact = {.type = contact_type.value()};
    Children children = {.elements = marked.parts.elements};
    if (next_is(children, xml::MD.Company)) {
        contact.company = exact_text(plain_text_element(take_child(children)), "md:Company");
    }
    if (next_is(children, xml::MD.GivenName)) {
        contact.given_name = exact_text(plain_text_element(take_child(children)), "md:GivenName");
    }
    if (next_is(children, xml::MD.SurName)) {
        contact.sur_name = exact_text(plain_text_element(take_child(children)), "md:SurName");
    }
    std::vector<std::string> email_addresses;
    while (next_is(children, xml::MD.EmailAddress)) {
        email_addresses.push_back(
            collapsed_text(plain_text_element(take_child(children)), "md:EmailAddress"));
    }
    if (!email_addresses.empty()) {
        contact.email_addresses = email_addresses;
    }
    std::vector<std::string> telephone_numbers;
    while (next_is(children, xml::MD.TelephoneNumber)) {
        telephone_numbers.push_back(
            exact_text(plain_text_element(take_child(children)), "md:TelephoneNumber"));
    }
    if (!telephone_numbers.empty()) {
        contact.telephone_numbers = telephone_numbers;
    }
    expect_all_children_taken(children, marked.where);
    return contact;
}

// True for a role descriptor of SAML metadata, of each type.
static bool is_role_descriptor(const xml::Name &name) {
    return name == xml::MD.SPSSODescriptor || name == xml::MD.IDPSSODescriptor ||
           (name.namespace_uri == xml::NS_METADATA &&
            (name.local_name == "AuthnAuthorityDescriptor" ||
             name.local_name == "AttributeAuthorityDescriptor" ||
             name.local_name == "PDPDescriptor" || name.local_name == "RoleDescriptor" ||
             name.local_name == "AffiliationDescriptor"));
}

// The descriptor must agree with the schema and with the rules with a code
// (descriptor-XML-16): the decoder reads the JSON that the encoder gives for it.
static void expect_valid(const SamlDescriptor &descriptor) {
    std::vector<DescriptorProblem> problems;
    try {
        json::decode_descriptor(json::encode_descriptor(Descriptor{descriptor}));
        problems = descriptor_rule_problems(descriptor);
        for (const DescriptorProblem &problem : descriptor_profile_problems(descriptor)) {
            problems.push_back(problem);
        }
    } catch (const DescriptorError &error) {
        problems.push_back(error.problem);
    }
    if (!problems.empty()) {
        throw DescriptorError{{.code = "descriptor-XML-16",
                               .pointer = problems[0].pointer,
                               .message = problems[0].code + ": " + problems[0].message}};
    }
}

// The algorithm support of the entity, or nothing if no list has an item.
static std::optional<AlgorithmSupport> algorithm_support_of_parts(const CommonParts &common) {
    if (common.digest_methods.empty() && common.signing_methods.empty()) {
        return std::nullopt;
    }
    AlgorithmSupport support;
    if (!common.digest_methods.empty()) {
        support.digest_methods = common.digest_methods;
    }
    if (!common.signing_methods.empty()) {
        support.signing_methods = common.signing_methods;
    }
    return support;
}

// The SAML form of a service provider with the common members. A list with no item is not
// there.
static SpDescriptor with_common_parts(SpDescriptor sp, const CommonParts &common,
                                      const std::vector<profiles::Profile> &conforms_to,
                                      const std::string &entity_id) {
    sp.conforms_to = conforms_to;
    sp.entity_id = entity_id;
    sp.keys = common.keys;
    if (!common.single_logout_services.empty()) {
        sp.single_logout_services = common.single_logout_services;
    }
    if (!common.name_id_formats.empty()) {
        sp.name_id_formats = common.name_id_formats;
    }
    sp.ui_info = common.ui_info;
    if (!common.role_extensions.empty()) {
        sp.role_extensions = common.role_extensions;
    }
    sp.organization = common.organization;
    if (!common.contacts.empty()) {
        sp.contacts = common.contacts;
    }
    sp.registration = common.registration;
    if (!common.entity_attributes.empty()) {
        sp.entity_attributes = common.entity_attributes;
    }
    sp.algorithm_support = algorithm_support_of_parts(common);
    if (!common.entity_extensions.empty()) {
        sp.entity_extensions = common.entity_extensions;
    }
    return sp;
}

// The SAML form of an identity provider with the common members, as for a service provider.
static IdpDescriptor with_common_parts(IdpDescriptor idp, const CommonParts &common,
                                       const std::vector<profiles::Profile> &conforms_to,
                                       const std::string &entity_id) {
    idp.conforms_to = conforms_to;
    idp.entity_id = entity_id;
    idp.keys = common.keys;
    if (!common.single_logout_services.empty()) {
        idp.single_logout_services = common.single_logout_services;
    }
    if (!common.name_id_formats.empty()) {
        idp.name_id_formats = common.name_id_formats;
    }
    idp.ui_info = common.ui_info;
    if (!common.role_extensions.empty()) {
        idp.role_extensions = common.role_extensions;
    }
    idp.organization = common.organization;
    if (!common.contacts.empty()) {
        idp.contacts = common.contacts;
    }
    idp.registration = common.registration;
    if (!common.entity_attributes.empty()) {
        idp.entity_attributes = common.entity_attributes;
    }
    idp.algorithm_support = algorithm_support_of_parts(common);
    if (!common.entity_extensions.empty()) {
        idp.entity_extensions = common.entity_extensions;
    }
    return idp;
}

ReadDescriptor read_descriptor(xml::Node root, const std::vector<profiles::Profile> &conforms_to) {
    if (root.name() != xml::MD.EntityDescriptor) {
        throw xml_error("02", "the root is not md:EntityDescriptor");
    }
    Marked marked = marked_parts(root);
    ReadDescriptor result;
    std::string entity_id = collapsed_text(take_necessary(marked, {"entityID"}), "entityID");
    std::optional<std::string> valid_until = take(marked, {"validUntil"});
    if (valid_until.has_value()) {
        result.issuance.valid_until = read_time(valid_until.value(), "validUntil");
    }
    result.issuance.cache_duration = take_uri(marked, {"cacheDuration"});
    result.issuance.id = take_uri(marked, {"ID"});
    expect_all_taken(marked);
    expect_no_text(marked);

    Children children = {.elements = marked.parts.elements};
    // The signature of the root is issuance data: the reader says only that it is there.
    if (next_is(children, xml::DSIG.Signature)) {
        take_child(children);
        result.issuance.signed_root = true;
    }
    CommonParts common;
    std::optional<SpType> sp_type;
    if (next_is(children, xml::MD.Extensions)) {
        read_entity_extensions(take_child(children), common, sp_type);
    }
    size_t first_role = children.next;
    while (children.next < children.elements.size() &&
           is_role_descriptor(children.elements[children.next].name())) {
        children.next = children.next + 1;
    }
    if (children.next - first_role != 1) {
        throw xml_error("03", "the entity descriptor does not have exactly one role descriptor");
    }
    xml::Node role = children.elements[first_role];
    if (role.name() != xml::MD.SPSSODescriptor && role.name() != xml::MD.IDPSSODescriptor) {
        throw xml_error("03", "the role descriptor is not md:SPSSODescriptor or "
                              "md:IDPSSODescriptor");
    }
    SamlForm form = read_role(role, common);
    if (next_is(children, xml::MD.Organization)) {
        common.organization = read_organization(take_child(children));
    }
    while (next_is(children, xml::MD.ContactPerson)) {
        common.contacts.push_back(read_contact(take_child(children)));
    }
    expect_all_children_taken(children, marked.where);

    switch (role_of(form)) {
    case SpDescriptor::role: {
        SpDescriptor sp =
            with_common_parts(std::get<SpDescriptor>(form), common, conforms_to, entity_id);
        if (sp_type.has_value()) {
            if (!sp.eidas.has_value()) {
                sp.eidas = SpEidas{};
            }
            sp.eidas.value().sp_type = sp_type;
        }
        result.descriptor = SamlDescriptor{.form = sp};
        break;
    }
    case IdpDescriptor::role:
        if (sp_type.has_value()) {
            throw xml_error("01", "the entity descriptor of an identity provider has "
                                  "eidas:SPType");
        }
        result.descriptor = SamlDescriptor{
            .form =
                with_common_parts(std::get<IdpDescriptor>(form), common, conforms_to, entity_id),
        };
        break;
    }
    expect_valid(result.descriptor);
    return result;
}
