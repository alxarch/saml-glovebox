#include "descriptor_forms.hpp"

#include <cstdint>
#include <string>
#include <vector>

#include "limits.hpp"
#include "xml/names.hpp"

// The namespaces that an extension element and the attribute of an extension element
// cannot have. SPECIFICATION.md, section 13.1.4.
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

// The declarations of the root of a written descriptor. The XML writer uses this table, so
// a new prefix of the root is also a prefix that an extension value cannot have.
static const std::vector<WriterNamespace> ROOT_NAMESPACES = {
    {"md", xml::NS_METADATA},   {"ds", xml::NS_DSIG},     {"saml", xml::NS_SAML},
    {"xsi", xml::NS_XSI},       {"xs", xml::NS_XS},       {"alg", xml::NS_ALG},
    {"mdattr", xml::NS_MDATTR}, {"mdrpi", xml::NS_MDRPI}, {"mdui", xml::NS_MDUI},
    {"shibmd", xml::NS_SHIBMD}, {"eidas", xml::NS_EIDAS}, {"idpdisc", xml::NS_IDPDISC},
    {"xenc11", xml::NS_XENC11},
};

// The other prefixes that a writer of this process declares, or that XML reserves. An
// extension value with the form of a QName with one of these prefixes is refused too.
// `x` and digits are the prefixes that libxml2 makes.
static const std::vector<std::string_view> OTHER_WRITER_PREFIXES = {
    "samlp",
    "xenc",
    "xml",
    "xmlns",
};

// The attribute xml:lang of an extension element: the one attribute of a reserved
// namespace that is permitted.
static const char XML_LANG_ATTRIBUTE[] = "{http://www.w3.org/XML/1998/namespace}lang";

static bool is_ascii_letter(char character) {
    return (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z');
}

static bool is_ascii_digit(char character) {
    return character >= '0' && character <= '9';
}

// A control character that the text of the schema refuses: U+0000 to U+0008, U+000B,
// U+000C, U+000E to U+001F. Tab, line feed and carriage return are permitted.
static bool is_refused_control(char character) {
    uint8_t byte = static_cast<uint8_t>(character);
    return byte < 0x20 && character != '\t' && character != '\n' && character != '\r';
}

// A character that a URI of the schema cannot have after its scheme: U+0000 to U+0020 and
// U+007F.
static bool is_space_or_control(char character) {
    uint8_t byte = static_cast<uint8_t>(character);
    return byte <= 0x20 || byte == 0x7F;
}

static bool is_edge_space(char character) {
    return character == ' ' || character == '\t' || character == '\r' || character == '\n';
}

// The definition `text` and the text of an attribute value: no refused control character,
// and no space, tab, carriage return or line feed at the start or at the end.
bool is_text(std::string_view text) {
    for (char character : text) {
        if (is_refused_control(character)) {
            return false;
        }
    }
    if (text.empty()) {
        return true;
    }
    return !is_edge_space(text.front()) && !is_edge_space(text.back());
}

// Text with no character of U+0000 to U+0020 and U+007F, and one character at least.
bool is_token(std::string_view text) {
    if (text.empty()) {
        return false;
    }
    for (char character : text) {
        if (is_space_or_control(character)) {
            return false;
        }
    }
    return true;
}

// The length of the scheme of a URI and its ":" ([A-Za-z][A-Za-z0-9+.-]*:), or 0 if the
// text does not start with a scheme.
static size_t scheme_length(std::string_view text) {
    if (text.empty() || !is_ascii_letter(text[0])) {
        return 0;
    }
    for (size_t i = 1; i < text.size(); i++) {
        char character = text[i];
        if (character == ':') {
            return i + 1;
        }
        bool permitted = is_ascii_letter(character) || is_ascii_digit(character) ||
                         character == '+' || character == '.' || character == '-';
        if (!permitted) {
            return 0;
        }
    }
    return 0;
}

// The definitions `uri` and `entity_id`: a scheme, ":", and a token.
bool is_uri(std::string_view text) {
    size_t scheme = scheme_length(text);
    return scheme > 0 && is_token(text.substr(scheme));
}

// The definition `http_url`: "http://" or "https://", and a token.
bool is_http_url(std::string_view text) {
    if (text.starts_with("https://")) {
        return is_token(text.substr(8));
    }
    if (text.starts_with("http://")) {
        return is_token(text.substr(7));
    }
    return false;
}

bool is_source_url(std::string_view text) {
    bool known_scheme =
        text.starts_with("https://") || text.starts_with("http://") || text.starts_with("file://");
    return known_scheme && text.size() <= MAX_SOURCE_URL_BYTES && is_token(text);
}

// "mailto:" and a token.
bool is_mailto(std::string_view text) {
    return text.starts_with("mailto:") && is_token(text.substr(7));
}

// The base64 text of the schema: whole groups of four, with the padding at the end.
bool is_der_base64(std::string_view text) {
    if (text.empty() || text.size() % 4 != 0) {
        return false;
    }
    size_t padding = 0;
    if (text.ends_with("==")) {
        padding = 2;
    } else if (text.ends_with("=")) {
        padding = 1;
    }
    if (padding > 0 && text.size() < 8) {
        return false;
    }
    for (size_t i = 0; i < text.size() - padding; i++) {
        char character = text[i];
        bool permitted = is_ascii_letter(character) || is_ascii_digit(character) ||
                         character == '+' || character == '/';
        if (!permitted) {
            return false;
        }
    }
    for (size_t i = text.size() - padding; i < text.size(); i++) {
        if (text[i] != '=') {
            return false;
        }
    }
    return true;
}

// An ISO 3166-1 alpha-2 code: two ASCII capital letters.
bool is_node_country(std::string_view text) {
    return text.size() == 2 && text[0] >= 'A' && text[0] <= 'Z' && text[1] >= 'A' && text[1] <= 'Z';
}

// The definition `lang`: [A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*.
bool is_lang(std::string_view text) {
    size_t part_length = 0;
    bool first_part = true;
    for (char character : text) {
        if (character == '-') {
            if (part_length == 0) {
                return false;
            }
            first_part = false;
            part_length = 0;
            continue;
        }
        bool permitted = is_ascii_letter(character) || (!first_part && is_ascii_digit(character));
        if (!permitted) {
            return false;
        }
        part_length = part_length + 1;
        if (part_length > 8) {
            return false;
        }
    }
    return part_length > 0;
}

// The definition `utc_time`: "2026-12-06T10:00:00Z".
bool is_utc_time(std::string_view text) {
    std::string_view form = "0000-00-00T00:00:00Z";
    if (text.size() != form.size()) {
        return false;
    }
    for (size_t i = 0; i < form.size(); i++) {
        if (form[i] == '0') {
            if (!is_ascii_digit(text[i])) {
                return false;
            }
        } else if (text[i] != form[i]) {
            return false;
        }
    }
    return true;
}

// The URL of a logo: an http or https URL, or a data URL of a PNG, JPEG, GIF or WebP
// image.
bool is_logo_url(std::string_view text) {
    if (is_http_url(text)) {
        return true;
    }
    for (std::string_view type : {"png", "jpeg", "gif", "webp"}) {
        std::string start = "data:image/" + std::string(type);
        if (!text.starts_with(start) || text.size() == start.size()) {
            continue;
        }
        char separator = text[start.size()];
        if (separator != ';' && separator != ',') {
            continue;
        }
        for (char character : text.substr(start.size() + 1)) {
            if (is_space_or_control(character)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

// A keyword: parts with no white space, no "+" and no refused control character, with one
// space between two parts.
bool is_keyword(std::string_view text) {
    if (text.empty() || text.front() == ' ' || text.back() == ' ') {
        return false;
    }
    char previous = 'x';
    for (char character : text) {
        if (character == '\t' || character == '\r' || character == '\n' || character == '+' ||
            is_refused_control(character)) {
            return false;
        }
        if (character == ' ' && previous == ' ') {
            return false;
        }
        previous = character;
    }
    return true;
}

// The definition `extension_name`: [A-Za-z_][A-Za-z0-9._-]*.
bool is_extension_name(std::string_view text) {
    if (text.empty() || !(is_ascii_letter(text[0]) || text[0] == '_')) {
        return false;
    }
    for (char character : text) {
        bool permitted = is_ascii_letter(character) || is_ascii_digit(character) ||
                         character == '.' || character == '_' || character == '-';
        if (!permitted) {
            return false;
        }
    }
    return true;
}

bool is_reserved_namespace(std::string_view uri) {
    for (std::string_view reserved : RESERVED_NAMESPACES) {
        if (uri == reserved) {
            return true;
        }
    }
    return false;
}

const std::vector<WriterNamespace> &descriptor_root_namespaces() {
    return ROOT_NAMESPACES;
}

// True for a prefix that the XML writer uses: a prefix of ROOT_NAMESPACES, a prefix of
// OTHER_WRITER_PREFIXES, or "x" and digits.
static bool is_writer_prefix(std::string_view prefix) {
    for (const WriterNamespace &known : ROOT_NAMESPACES) {
        if (prefix == known.prefix) {
            return true;
        }
    }
    for (std::string_view known : OTHER_WRITER_PREFIXES) {
        if (prefix == known) {
            return true;
        }
    }
    if (prefix.size() < 2 || prefix[0] != 'x') {
        return false;
    }
    for (char character : prefix.substr(1)) {
        if (!is_ascii_digit(character)) {
            return false;
        }
    }
    return true;
}

// The definition `extension_value`: no refused control character, and not the form of a
// QName with a prefix of the XML writer, with or without white space around it.
bool is_extension_value(std::string_view text) {
    for (char character : text) {
        if (is_refused_control(character)) {
            return false;
        }
    }
    std::optional<std::string_view> prefix = qname_prefix(text);
    return !prefix.has_value() || !is_writer_prefix(prefix.value());
}

std::optional<std::string_view> qname_prefix(std::string_view text) {
    size_t start = 0;
    size_t end = text.size();
    while (start < end && is_edge_space(text[start])) {
        start = start + 1;
    }
    while (end > start && is_edge_space(text[end - 1])) {
        end = end - 1;
    }
    std::string_view core = text.substr(start, end - start);
    size_t colon = core.find(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::nullopt;
    }
    if (!is_extension_name(core.substr(0, colon)) || !is_extension_name(core.substr(colon + 1))) {
        return std::nullopt;
    }
    return core.substr(0, colon);
}

// The name of an attribute of an extension element: the local name, or "{namespace}local"
// with a namespace that is not reserved, or the name of xml:lang.
bool is_extension_attribute_name(std::string_view text) {
    if (text == XML_LANG_ATTRIBUTE) {
        return true;
    }
    if (!text.starts_with("{")) {
        return is_extension_name(text);
    }
    size_t close = text.find('}');
    if (close == std::string_view::npos) {
        return false;
    }
    std::string_view uri = text.substr(1, close - 1);
    if (uri.find('{') != std::string_view::npos || !is_uri(uri)) {
        return false;
    }
    return !is_reserved_namespace(uri) && is_extension_name(text.substr(close + 1));
}

bool is_xml_text_within(std::string_view text, size_t maximum) {
    if (text.size() > maximum) {
        return false;
    }
    return text.find("\xEF\xBF\xBE") == std::string_view::npos &&
           text.find("\xEF\xBF\xBF") == std::string_view::npos;
}
