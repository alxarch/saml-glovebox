#include "descriptor.hpp"

#include <cstdint>
#include <set>
#include <stdexcept>

#include <yyjson.h>

#include "../handles.hpp"
#include "../limits.hpp"

namespace json {

static const char CODE_JSON_STRICT[] = "descriptor-JSON-01";
static const char CODE_FORM[] = "descriptor-JSON-02";
static const char CODE_VERSION[] = "descriptor-VERSION-01";
static const char CODE_PROTOCOL[] = "descriptor-PROTOCOL-01";

static const char DOCUMENT_WORD[] = "saml-glovebox-descriptor";
static const char PROTOCOL_SAML[] = "saml";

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

// The prefixes that the XML writer uses. An extension value with the form of a QName with
// one of these prefixes is refused: the JSON has no prefixes. `x` and digits are the
// prefixes that libxml2 makes.
static const std::vector<std::string_view> WRITER_PREFIXES = {
    "md",    "ds",    "saml",    "samlp", "alg", "mdui", "mdattr", "shibmd",
    "eidas", "mdrpi", "idpdisc", "xenc",  "xsi", "xs",   "xml",    "xmlns",
};

// The attribute xml:lang of an extension element: the one attribute of a reserved
// namespace that is permitted.
static const char XML_LANG_ATTRIBUTE[] = "{http://www.w3.org/XML/1998/namespace}lang";

static const char NS_XML_SCHEMA[] = "http://www.w3.org/2001/XMLSchema";

// The levels of extension elements: the schema has one definition for each level.
static const int64_t MAX_EXTENSION_LEVELS = 4;

// ---- Errors ----

static DescriptorError form_error(const std::string &pointer, const std::string &message) {
    return DescriptorError{{.code = CODE_FORM, .pointer = pointer, .message = message}};
}

// The JSON pointer of a member of the object at `pointer` (RFC 6901: "~" is "~0" and "/"
// is "~1").
static std::string member_pointer(const std::string &pointer, std::string_view name) {
    std::string result = pointer + "/";
    for (char character : name) {
        if (character == '~') {
            result += "~0";
        } else if (character == '/') {
            result += "~1";
        } else {
            result += character;
        }
    }
    return result;
}

// The JSON pointer of an item of the array at `pointer`.
static std::string item_pointer(const std::string &pointer, size_t index) {
    return pointer + "/" + std::to_string(index);
}

// ---- The forms of a text ----

// The characters of a text that the schema counts: the code points of UTF-8, not the bytes.
static size_t character_count(std::string_view text) {
    size_t count = 0;
    for (char character : text) {
        uint8_t byte = static_cast<uint8_t>(character);
        if ((byte & 0xC0) != 0x80) {
            count = count + 1;
        }
    }
    return count;
}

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
static bool is_text(std::string_view text) {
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
static bool is_token(std::string_view text) {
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
static bool is_uri(std::string_view text) {
    size_t scheme = scheme_length(text);
    return scheme > 0 && is_token(text.substr(scheme));
}

// The definition `http_url`: "http://" or "https://", and a token.
static bool is_http_url(std::string_view text) {
    if (text.starts_with("https://")) {
        return is_token(text.substr(8));
    }
    if (text.starts_with("http://")) {
        return is_token(text.substr(7));
    }
    return false;
}

// "mailto:" and a token.
static bool is_mailto(std::string_view text) {
    return text.starts_with("mailto:") && is_token(text.substr(7));
}

// The definition `lang`: [A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*.
static bool is_lang(std::string_view text) {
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
static bool is_utc_time(std::string_view text) {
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

static bool is_base64_character(char character) {
    return is_ascii_letter(character) || is_ascii_digit(character) || character == '+' ||
           character == '/';
}

// The base64 text of DER bytes: groups of four characters, the last group with "=" or
// "==" at its end or with none, and one group at least that has no "=".
static bool is_der_base64(std::string_view text) {
    if (text.size() < 4 || text.size() % 4 != 0) {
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
        if (!is_base64_character(text[i])) {
            return false;
        }
    }
    return true;
}

// The URL of a logo: an http or https URL, or a data URL of a PNG, JPEG, GIF or WebP
// image.
static bool is_logo_url(std::string_view text) {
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
static bool is_keyword(std::string_view text) {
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
static bool is_extension_name(std::string_view text) {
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

static bool is_reserved_namespace(std::string_view uri) {
    for (std::string_view reserved : RESERVED_NAMESPACES) {
        if (uri == reserved) {
            return true;
        }
    }
    return false;
}

// True for a prefix that the XML writer uses: a word of WRITER_PREFIXES, or "x" and
// digits.
static bool is_writer_prefix(std::string_view prefix) {
    for (std::string_view known : WRITER_PREFIXES) {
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
static bool is_extension_value(std::string_view text) {
    for (char character : text) {
        if (is_refused_control(character)) {
            return false;
        }
    }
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
    if (colon == std::string_view::npos) {
        return true;
    }
    bool qname =
        is_writer_prefix(core.substr(0, colon)) && is_extension_name(core.substr(colon + 1));
    return !qname;
}

// The name of an attribute of an extension element: the local name, or "{namespace}local"
// with a namespace that is not reserved, or the name of xml:lang.
static bool is_extension_attribute_name(std::string_view text) {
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

// ---- Reading values ----

// The members of a JSON object, with the place of the object.
struct Members {
    yyjson_val *object;
    std::string pointer;
};

// The object at `pointer`. Throws for a value that is not an object, and for a member
// whose name is not in `permitted`: each object of the descriptor is closed.
static Members expect_object(yyjson_val *value, const std::string &pointer,
                             const std::vector<std::string_view> &permitted) {
    if (!yyjson_is_obj(value)) {
        throw form_error(pointer, "the value is not an object");
    }
    yyjson_obj_iter iterator = yyjson_obj_iter_with(value);
    for (yyjson_val *key = yyjson_obj_iter_next(&iterator); key != nullptr;
         key = yyjson_obj_iter_next(&iterator)) {
        std::string_view name(yyjson_get_str(key), yyjson_get_len(key));
        bool known = false;
        for (std::string_view word : permitted) {
            if (name == word) {
                known = true;
            }
        }
        if (!known) {
            throw form_error(member_pointer(pointer, name), "the member is not permitted here");
        }
    }
    return {.object = value, .pointer = pointer};
}

// A member of the object, or nullptr if the object does not have it.
static yyjson_val *find_member(const Members &members, const char *name) {
    return yyjson_obj_get(members.object, name);
}

// A member that is necessary.
static yyjson_val *expect_member(const Members &members, const char *name) {
    yyjson_val *value = yyjson_obj_get(members.object, name);
    if (value == nullptr) {
        throw form_error(members.pointer, std::string("the member ") + name + " is necessary");
    }
    return value;
}

static bool read_bool(yyjson_val *value, const std::string &pointer) {
    if (!yyjson_is_bool(value)) {
        throw form_error(pointer, "the value is not true or false");
    }
    return yyjson_get_bool(value);
}

// An integer from `minimum` to `maximum`. A number with a fraction or an exponent is not
// an integer.
static int64_t read_integer(yyjson_val *value, const std::string &pointer, int64_t minimum,
                            int64_t maximum) {
    if (!yyjson_is_int(value)) {
        throw form_error(pointer, "the value is not an integer");
    }
    if (yyjson_is_uint(value) && yyjson_get_uint(value) > static_cast<uint64_t>(maximum)) {
        throw form_error(pointer, "the number is out of range");
    }
    int64_t number = yyjson_get_sint(value);
    if (yyjson_is_uint(value)) {
        number = static_cast<int64_t>(yyjson_get_uint(value));
    }
    if (number < minimum || number > maximum) {
        throw form_error(pointer, "the number is out of range");
    }
    return number;
}

// descriptor-TEXT-01: a text is not more bytes than its maximum in characters; the schema
// counts characters and the process counts bytes. descriptor-TEXT-02: no text has U+FFFE or
// U+FFFF, which XML 1.0 cannot have.
static void expect_xml_text(std::string_view text, const std::string &pointer, size_t maximum) {
    if (text.size() > maximum) {
        throw DescriptorError{{.code = "descriptor-TEXT-01",
                               .pointer = pointer,
                               .message = "the text is more bytes than its maximum"}};
    }
    if (text.find("\xEF\xBF\xBE") != std::string_view::npos ||
        text.find("\xEF\xBF\xBF") != std::string_view::npos) {
        throw DescriptorError{{.code = "descriptor-TEXT-02",
                               .pointer = pointer,
                               .message = "the text has U+FFFE or U+FFFF"}};
    }
}

// A text of `minimum` to `maximum` characters.
static std::string read_string(yyjson_val *value, const std::string &pointer, size_t minimum,
                               size_t maximum) {
    if (!yyjson_is_str(value)) {
        throw form_error(pointer, "the value is not a text");
    }
    std::string text(yyjson_get_str(value), yyjson_get_len(value));
    size_t count = character_count(text);
    if (count < minimum || count > maximum) {
        throw form_error(pointer, "the length of the text is not permitted");
    }
    expect_xml_text(text, pointer, maximum);
    return text;
}

// Throws the form error "the text does not have the form of <form>" if `correct` is false.
static void expect_form(bool correct, const std::string &pointer, const std::string &form) {
    if (!correct) {
        throw form_error(pointer, "the text does not have the form of " + form);
    }
}

// The definition `text` of 1 to `maximum` characters.
static std::string read_text(yyjson_val *value, const std::string &pointer, size_t maximum) {
    std::string text = read_string(value, pointer, 1, maximum);
    expect_form(is_text(text), pointer, "a text with no white space at its ends");
    return text;
}

static std::string read_uri(yyjson_val *value, const std::string &pointer, size_t maximum) {
    std::string text = read_string(value, pointer, 1, maximum);
    expect_form(is_uri(text), pointer, "an absolute URI");
    return text;
}

static std::string read_http_url(yyjson_val *value, const std::string &pointer) {
    std::string text = read_string(value, pointer, 1, 2048);
    expect_form(is_http_url(text), pointer, "an http or https URL");
    return text;
}

static std::string read_lang(yyjson_val *value, const std::string &pointer) {
    std::string text = read_string(value, pointer, 1, 64);
    expect_form(is_lang(text), pointer, "a language tag");
    return text;
}

// The items of an array of `minimum` to `maximum` items.
static std::vector<yyjson_val *> read_array(yyjson_val *value, const std::string &pointer,
                                            size_t minimum, size_t maximum) {
    if (!yyjson_is_arr(value)) {
        throw form_error(pointer, "the value is not a list");
    }
    size_t size = yyjson_arr_size(value);
    if (size < minimum || size > maximum) {
        throw form_error(pointer, "the number of items is not permitted");
    }
    std::vector<yyjson_val *> items;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(value);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != nullptr;
         item = yyjson_arr_iter_next(&iterator)) {
        items.push_back(item);
    }
    return items;
}

// Throws if two items of a list are equal (uniqueItems).
static void expect_unique_texts(const std::vector<std::string> &texts, const std::string &pointer) {
    std::set<std::string> seen(texts.begin(), texts.end());
    if (seen.size() != texts.size()) {
        throw form_error(pointer, "the list has two equal items");
    }
}

// A list of 1 to `maximum` texts of the definition `text`.
static std::vector<std::string> read_text_list(yyjson_val *value, const std::string &pointer,
                                               size_t maximum, size_t maximum_length) {
    std::vector<std::string> texts;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, maximum);
    for (size_t i = 0; i < items.size(); i++) {
        texts.push_back(read_text(items[i], item_pointer(pointer, i), maximum_length));
    }
    return texts;
}

// ---- The shapes of the descriptor ----

static LocalizedText read_localized_text(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"lang", "text"});
    return {
        .lang = read_lang(expect_member(members, "lang"), member_pointer(pointer, "lang")),
        .text = read_text(expect_member(members, "text"), member_pointer(pointer, "text"), 2048),
    };
}

static std::vector<LocalizedText> read_localized_texts(yyjson_val *value,
                                                       const std::string &pointer) {
    std::vector<LocalizedText> texts;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 32);
    for (size_t i = 0; i < items.size(); i++) {
        texts.push_back(read_localized_text(items[i], item_pointer(pointer, i)));
    }
    return texts;
}

static LocalizedUrl read_localized_url(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"lang", "url"});
    return {
        .lang = read_lang(expect_member(members, "lang"), member_pointer(pointer, "lang")),
        .url = read_http_url(expect_member(members, "url"), member_pointer(pointer, "url")),
    };
}

static std::vector<LocalizedUrl> read_localized_urls(yyjson_val *value,
                                                     const std::string &pointer) {
    std::vector<LocalizedUrl> urls;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 32);
    for (size_t i = 0; i < items.size(); i++) {
        urls.push_back(read_localized_url(items[i], item_pointer(pointer, i)));
    }
    return urls;
}

static Organization read_organization(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"names", "display_names", "urls"});
    return {
        .names =
            read_localized_texts(expect_member(members, "names"), member_pointer(pointer, "names")),
        .display_names = read_localized_texts(expect_member(members, "display_names"),
                                              member_pointer(pointer, "display_names")),
        .urls =
            read_localized_urls(expect_member(members, "urls"), member_pointer(pointer, "urls")),
    };
}

static Contact read_contact(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(
        value, pointer,
        {"type", "company", "given_name", "sur_name", "email_addresses", "telephone_numbers"});
    std::string type_pointer = member_pointer(pointer, "type");
    std::optional<ContactType> type =
        contact_type_from_text(read_string(expect_member(members, "type"), type_pointer, 1, 64));
    if (!type.has_value()) {
        throw form_error(type_pointer, "the contact type is not a word of the list");
    }
    Contact contact = {.type = type.value()};
    if (yyjson_val *member = find_member(members, "company")) {
        contact.company = read_text(member, member_pointer(pointer, "company"), 2048);
    }
    if (yyjson_val *member = find_member(members, "given_name")) {
        contact.given_name = read_text(member, member_pointer(pointer, "given_name"), 2048);
    }
    if (yyjson_val *member = find_member(members, "sur_name")) {
        contact.sur_name = read_text(member, member_pointer(pointer, "sur_name"), 2048);
    }
    if (yyjson_val *member = find_member(members, "email_addresses")) {
        std::string list_pointer = member_pointer(pointer, "email_addresses");
        std::vector<yyjson_val *> items = read_array(member, list_pointer, 1, 8);
        for (size_t i = 0; i < items.size(); i++) {
            std::string item = item_pointer(list_pointer, i);
            std::string address = read_string(items[i], item, 1, 1024);
            expect_form(is_mailto(address), item, "a mailto: URI");
            contact.email_addresses.push_back(address);
        }
        expect_unique_texts(contact.email_addresses, list_pointer);
    }
    if (yyjson_val *member = find_member(members, "telephone_numbers")) {
        std::string list_pointer = member_pointer(pointer, "telephone_numbers");
        contact.telephone_numbers = read_text_list(member, list_pointer, 8, 2048);
        expect_unique_texts(contact.telephone_numbers, list_pointer);
    }
    return contact;
}

// The text of an attribute value: 0 to 4096 characters, with no white space at its ends.
static std::string read_value_text(yyjson_val *value, const std::string &pointer) {
    std::string text = read_string(value, pointer, 0, 4096);
    expect_form(is_text(text), pointer, "a text with no white space at its ends");
    return text;
}

static DescriptorAttributeValue read_attribute_value(yyjson_val *value,
                                                     const std::string &pointer) {
    if (!yyjson_is_obj(value)) {
        throw form_error(pointer, "the value is not an object");
    }
    yyjson_val *tag = yyjson_obj_get(value, "type");
    std::string tag_pointer = member_pointer(pointer, "type");
    if (tag == nullptr) {
        throw form_error(pointer, "the member type is necessary");
    }
    std::string word = read_string(tag, tag_pointer, 0, 64);
    if (word == "text") {
        Members members = expect_object(value, pointer, {"type", "text"});
        return TextValue{
            .text =
                read_value_text(expect_member(members, "text"), member_pointer(pointer, "text")),
        };
    }
    if (word == "typed_text") {
        Members members = expect_object(value, pointer, {"type", "xsi_type", "text"});
        std::string type_pointer = member_pointer(pointer, "xsi_type");
        Members type =
            expect_object(expect_member(members, "xsi_type"), type_pointer, {"namespace", "name"});
        std::string namespace_pointer = member_pointer(type_pointer, "namespace");
        if (read_string(expect_member(type, "namespace"), namespace_pointer, 1, 2048) !=
            NS_XML_SCHEMA) {
            throw form_error(namespace_pointer, "the namespace is not that of XML Schema");
        }
        std::string name_pointer = member_pointer(type_pointer, "name");
        std::optional<XsiType> xsi_type =
            xsi_type_from_name(read_string(expect_member(type, "name"), name_pointer, 1, 64));
        if (!xsi_type.has_value()) {
            throw form_error(name_pointer, "the type is not string or anyURI");
        }
        return TypedTextValue{
            .xsi_type = xsi_type.value(),
            .text =
                read_value_text(expect_member(members, "text"), member_pointer(pointer, "text")),
        };
    }
    throw form_error(tag_pointer, "the type is not text or typed_text");
}

static std::vector<DescriptorAttributeValue> read_attribute_values(yyjson_val *value,
                                                                   const std::string &pointer) {
    std::vector<DescriptorAttributeValue> values;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        values.push_back(read_attribute_value(items[i], item_pointer(pointer, i)));
    }
    return values;
}

// A saml:Attribute. `values_necessary` is true for an entity attribute.
static DescriptorAttribute read_attribute(yyjson_val *value, const std::string &pointer,
                                          bool values_necessary) {
    Members members =
        expect_object(value, pointer, {"name", "name_format", "friendly_name", "values"});
    DescriptorAttribute attribute = {
        .name = read_text(expect_member(members, "name"), member_pointer(pointer, "name"), 2048),
    };
    if (yyjson_val *member = find_member(members, "name_format")) {
        attribute.name_format = read_uri(member, member_pointer(pointer, "name_format"), 2048);
    }
    if (yyjson_val *member = find_member(members, "friendly_name")) {
        attribute.friendly_name = read_text(member, member_pointer(pointer, "friendly_name"), 2048);
    }
    yyjson_val *values = find_member(members, "values");
    if (values == nullptr && values_necessary) {
        throw form_error(pointer, "the member values is necessary");
    }
    if (values != nullptr) {
        attribute.values = read_attribute_values(values, member_pointer(pointer, "values"));
    }
    return attribute;
}

static std::vector<DescriptorAttribute>
read_attributes(yyjson_val *value, const std::string &pointer, bool values_necessary) {
    std::vector<DescriptorAttribute> attributes;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        attributes.push_back(read_attribute(items[i], item_pointer(pointer, i), values_necessary));
    }
    return attributes;
}

static RequestedAttribute read_requested_attribute(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(
        value, pointer, {"name", "name_format", "friendly_name", "is_required", "values"});
    RequestedAttribute attribute = {
        .name = read_text(expect_member(members, "name"), member_pointer(pointer, "name"), 2048),
        .is_required = read_bool(expect_member(members, "is_required"),
                                 member_pointer(pointer, "is_required")),
    };
    if (yyjson_val *member = find_member(members, "name_format")) {
        attribute.name_format = read_uri(member, member_pointer(pointer, "name_format"), 2048);
    }
    if (yyjson_val *member = find_member(members, "friendly_name")) {
        attribute.friendly_name = read_text(member, member_pointer(pointer, "friendly_name"), 2048);
    }
    if (yyjson_val *member = find_member(members, "values")) {
        attribute.values = read_attribute_values(member, member_pointer(pointer, "values"));
    }
    return attribute;
}

static int64_t read_index(yyjson_val *value, const std::string &pointer) {
    return read_integer(value, pointer, 0, 65535);
}

static AttributeConsumingService read_attribute_consuming_service(yyjson_val *value,
                                                                  const std::string &pointer) {
    Members members =
        expect_object(value, pointer, {"index", "names", "descriptions", "requested_attributes"});
    AttributeConsumingService service = {
        .index = read_index(expect_member(members, "index"), member_pointer(pointer, "index")),
        .names =
            read_localized_texts(expect_member(members, "names"), member_pointer(pointer, "names")),
    };
    if (yyjson_val *member = find_member(members, "descriptions")) {
        service.descriptions =
            read_localized_texts(member, member_pointer(pointer, "descriptions"));
    }
    std::string list_pointer = member_pointer(pointer, "requested_attributes");
    std::vector<yyjson_val *> items =
        read_array(expect_member(members, "requested_attributes"), list_pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        service.requested_attributes.push_back(
            read_requested_attribute(items[i], item_pointer(list_pointer, i)));
    }
    return service;
}

static AttributeConsumingServices read_attribute_consuming_services(yyjson_val *value,
                                                                    const std::string &pointer) {
    Members members = expect_object(value, pointer, {"default_index", "services"});
    AttributeConsumingServices services = {
        .default_index = read_index(expect_member(members, "default_index"),
                                    member_pointer(pointer, "default_index")),
    };
    std::string list_pointer = member_pointer(pointer, "services");
    std::vector<yyjson_val *> items =
        read_array(expect_member(members, "services"), list_pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        services.services.push_back(
            read_attribute_consuming_service(items[i], item_pointer(list_pointer, i)));
    }
    return services;
}

// The word of a binding: "post" or "redirect". `post_only` is true where the schema has
// "post" only.
static Binding read_binding(yyjson_val *value, const std::string &pointer, bool post_only) {
    std::optional<Binding> binding = binding_from_text(read_string(value, pointer, 1, 64));
    if (!binding.has_value()) {
        throw form_error(pointer, "the binding is not post or redirect");
    }
    if (post_only && binding.value() != Binding::POST) {
        throw form_error(pointer, "the binding is not post");
    }
    return binding.value();
}

static AssertionConsumerServices read_assertion_consumer_services(yyjson_val *value,
                                                                  const std::string &pointer) {
    Members members = expect_object(value, pointer, {"default_index", "endpoints"});
    AssertionConsumerServices services = {
        .default_index = read_index(expect_member(members, "default_index"),
                                    member_pointer(pointer, "default_index")),
    };
    std::string list_pointer = member_pointer(pointer, "endpoints");
    std::vector<yyjson_val *> items =
        read_array(expect_member(members, "endpoints"), list_pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(list_pointer, i);
        Members endpoint = expect_object(items[i], item, {"index", "binding", "location"});
        read_binding(expect_member(endpoint, "binding"), member_pointer(item, "binding"), true);
        services.endpoints.push_back({
            .index = read_index(expect_member(endpoint, "index"), member_pointer(item, "index")),
            .location = read_http_url(expect_member(endpoint, "location"),
                                      member_pointer(item, "location")),
        });
    }
    return services;
}

static std::vector<SingleSignOnService> read_single_sign_on_services(yyjson_val *value,
                                                                     const std::string &pointer) {
    std::vector<SingleSignOnService> services;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 16);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        Members endpoint = expect_object(items[i], item, {"binding", "location"});
        services.push_back({
            .binding = read_binding(expect_member(endpoint, "binding"),
                                    member_pointer(item, "binding"), false),
            .location = read_http_url(expect_member(endpoint, "location"),
                                      member_pointer(item, "location")),
        });
    }
    return services;
}

static std::vector<SingleLogoutService> read_single_logout_services(yyjson_val *value,
                                                                    const std::string &pointer) {
    std::vector<SingleLogoutService> services;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 16);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        Members endpoint =
            expect_object(items[i], item, {"binding", "location", "response_location"});
        SingleLogoutService service = {
            .binding = read_binding(expect_member(endpoint, "binding"),
                                    member_pointer(item, "binding"), false),
            .location = read_http_url(expect_member(endpoint, "location"),
                                      member_pointer(item, "location")),
        };
        if (yyjson_val *member = find_member(endpoint, "response_location")) {
            service.response_location =
                read_http_url(member, member_pointer(item, "response_location"));
        }
        services.push_back(service);
    }
    return services;
}

static DiscoveryResponses read_discovery_responses(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"default_index", "endpoints"});
    DiscoveryResponses responses = {
        .default_index = read_index(expect_member(members, "default_index"),
                                    member_pointer(pointer, "default_index")),
    };
    std::string list_pointer = member_pointer(pointer, "endpoints");
    std::vector<yyjson_val *> items =
        read_array(expect_member(members, "endpoints"), list_pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(list_pointer, i);
        Members endpoint = expect_object(items[i], item, {"index", "location"});
        responses.endpoints.push_back({
            .index = read_index(expect_member(endpoint, "index"), member_pointer(item, "index")),
            .location = read_http_url(expect_member(endpoint, "location"),
                                      member_pointer(item, "location")),
        });
    }
    return responses;
}

static CertificateSource read_certificate(yyjson_val *value, const std::string &pointer) {
    if (!yyjson_is_obj(value)) {
        throw form_error(pointer, "the value is not an object");
    }
    yyjson_val *tag = yyjson_obj_get(value, "source");
    std::string tag_pointer = member_pointer(pointer, "source");
    if (tag == nullptr) {
        throw form_error(pointer, "the member source is necessary");
    }
    std::string word = read_string(tag, tag_pointer, 0, 64);
    if (word == "file") {
        Members members = expect_object(value, pointer, {"source", "path"});
        std::string path_pointer = member_pointer(pointer, "path");
        std::string path = read_string(expect_member(members, "path"), path_pointer, 1, 4096);
        expect_form(is_text(path), path_pointer, "a path with no white space at its ends");
        return CertificateFile{.path = path};
    }
    if (word == "inline") {
        Members members = expect_object(value, pointer, {"source", "der_base64"});
        std::string text_pointer = member_pointer(pointer, "der_base64");
        std::string text =
            read_string(expect_member(members, "der_base64"), text_pointer, 1, 16384);
        expect_form(is_der_base64(text), text_pointer, "base64 text with no white space");
        return CertificateInline{.der_base64 = text};
    }
    throw form_error(tag_pointer, "the source is not file or inline");
}

static std::vector<EncryptionMethod> read_content_encryption_methods(yyjson_val *value,
                                                                     const std::string &pointer) {
    std::vector<EncryptionMethod> methods;
    std::vector<std::string> words;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 8);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        std::string word = read_string(items[i], item, 1, 64);
        std::optional<EncryptionMethod> method = encryption_method_from_word(word);
        if (!method.has_value()) {
            throw form_error(item, "the algorithm is not a word of the list");
        }
        methods.push_back(method.value());
        words.push_back(word);
    }
    expect_unique_texts(words, pointer);
    return methods;
}

static std::vector<KeyTransportAlgorithm> read_key_transport_methods(yyjson_val *value,
                                                                     const std::string &pointer) {
    std::vector<KeyTransportAlgorithm> methods;
    std::vector<std::string> words;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 8);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        std::string word = read_string(items[i], item, 1, 64);
        // The descriptor names the key transports of RSA; ECDH-ES is not one of them.
        std::optional<KeyTransportAlgorithm> method = key_transport_from_text(word);
        if (!method.has_value() || method.value() == KeyTransportAlgorithm::ECDH_ES) {
            throw form_error(item, "the algorithm is not rsa-oaep-mgf1p or rsa-oaep-sha256");
        }
        methods.push_back(method.value());
        words.push_back(word);
    }
    expect_unique_texts(words, pointer);
    return methods;
}

static DescriptorKey read_key(yyjson_val *value, const std::string &pointer) {
    if (!yyjson_is_obj(value)) {
        throw form_error(pointer, "the value is not an object");
    }
    yyjson_val *tag = yyjson_obj_get(value, "use");
    std::string tag_pointer = member_pointer(pointer, "use");
    if (tag == nullptr) {
        throw form_error(pointer, "the member use is necessary");
    }
    std::string word = read_string(tag, tag_pointer, 0, 64);
    if (word == "signing") {
        Members members = expect_object(value, pointer, {"use", "certificate"});
        return SigningKey{
            .certificate = read_certificate(expect_member(members, "certificate"),
                                            member_pointer(pointer, "certificate")),
        };
    }
    if (word != "encryption" && word != "signing_and_encryption") {
        throw form_error(tag_pointer,
                         "the use is not signing, encryption or signing_and_encryption");
    }
    Members members = expect_object(
        value, pointer,
        {"use", "certificate", "content_encryption_methods", "key_transport_methods"});
    CertificateSource certificate = read_certificate(expect_member(members, "certificate"),
                                                     member_pointer(pointer, "certificate"));
    std::vector<EncryptionMethod> content;
    if (yyjson_val *member = find_member(members, "content_encryption_methods")) {
        content = read_content_encryption_methods(
            member, member_pointer(pointer, "content_encryption_methods"));
    }
    std::vector<KeyTransportAlgorithm> transport;
    if (yyjson_val *member = find_member(members, "key_transport_methods")) {
        transport =
            read_key_transport_methods(member, member_pointer(pointer, "key_transport_methods"));
    }
    if (word == "encryption") {
        return EncryptionKey{
            .certificate = certificate,
            .content_encryption_methods = content,
            .key_transport_methods = transport,
        };
    }
    return SigningAndEncryptionKey{
        .certificate = certificate,
        .content_encryption_methods = content,
        .key_transport_methods = transport,
    };
}

static std::vector<DescriptorKey> read_keys(yyjson_val *value, const std::string &pointer) {
    std::vector<DescriptorKey> keys;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 8);
    bool one_signs = false;
    for (size_t i = 0; i < items.size(); i++) {
        DescriptorKey key = read_key(items[i], item_pointer(pointer, i));
        one_signs = one_signs || key_signs(key);
        keys.push_back(key);
    }
    if (!one_signs) {
        throw form_error(pointer, "no key can sign: one key at least has the use signing or "
                                  "signing_and_encryption");
    }
    return keys;
}

static Keywords read_keywords(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"lang", "words"});
    Keywords keywords = {
        .lang = read_lang(expect_member(members, "lang"), member_pointer(pointer, "lang")),
    };
    std::string list_pointer = member_pointer(pointer, "words");
    std::vector<yyjson_val *> items =
        read_array(expect_member(members, "words"), list_pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(list_pointer, i);
        std::string word = read_string(items[i], item, 1, 256);
        expect_form(is_keyword(word), item, "a keyword");
        keywords.words.push_back(word);
    }
    expect_unique_texts(keywords.words, list_pointer);
    return keywords;
}

static Logo read_logo(yyjson_val *value, const std::string &pointer) {
    Members members =
        expect_object(value, pointer, {"url", "width_pixels", "height_pixels", "lang"});
    std::string url_pointer = member_pointer(pointer, "url");
    std::string url = read_string(expect_member(members, "url"), url_pointer, 1, 65536);
    expect_form(is_logo_url(url), url_pointer, "an http or https URL, or a data URL of an image");
    Logo logo = {
        .url = url,
        .width_pixels = read_integer(expect_member(members, "width_pixels"),
                                     member_pointer(pointer, "width_pixels"), 1, 100000),
        .height_pixels = read_integer(expect_member(members, "height_pixels"),
                                      member_pointer(pointer, "height_pixels"), 1, 100000),
    };
    if (yyjson_val *member = find_member(members, "lang")) {
        logo.lang = read_lang(member, member_pointer(pointer, "lang"));
    }
    return logo;
}

static UiInfo read_ui_info(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer,
                                    {"display_names", "descriptions", "keywords",
                                     "information_urls", "privacy_statement_urls", "logos"});
    if (yyjson_obj_size(value) == 0) {
        throw form_error(pointer, "the object has no member");
    }
    UiInfo info;
    if (yyjson_val *member = find_member(members, "display_names")) {
        info.display_names = read_localized_texts(member, member_pointer(pointer, "display_names"));
    }
    if (yyjson_val *member = find_member(members, "descriptions")) {
        info.descriptions = read_localized_texts(member, member_pointer(pointer, "descriptions"));
    }
    if (yyjson_val *member = find_member(members, "keywords")) {
        std::string list_pointer = member_pointer(pointer, "keywords");
        std::vector<yyjson_val *> items = read_array(member, list_pointer, 1, 32);
        for (size_t i = 0; i < items.size(); i++) {
            info.keywords.push_back(read_keywords(items[i], item_pointer(list_pointer, i)));
        }
    }
    if (yyjson_val *member = find_member(members, "information_urls")) {
        info.information_urls =
            read_localized_urls(member, member_pointer(pointer, "information_urls"));
    }
    if (yyjson_val *member = find_member(members, "privacy_statement_urls")) {
        info.privacy_statement_urls =
            read_localized_urls(member, member_pointer(pointer, "privacy_statement_urls"));
    }
    if (yyjson_val *member = find_member(members, "logos")) {
        std::string list_pointer = member_pointer(pointer, "logos");
        std::vector<yyjson_val *> items = read_array(member, list_pointer, 1, 16);
        for (size_t i = 0; i < items.size(); i++) {
            info.logos.push_back(read_logo(items[i], item_pointer(list_pointer, i)));
        }
    }
    return info;
}

// A list of hints: each one a token of 1 to `maximum_length` characters; with
// `uri_form`, each one an absolute URI.
static std::vector<std::string> read_hints(yyjson_val *value, const std::string &pointer,
                                           size_t maximum_length, bool uri_form) {
    std::vector<std::string> hints;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        std::string hint = read_string(items[i], item, 1, maximum_length);
        if (uri_form) {
            expect_form(is_uri(hint), item, "an absolute URI");
        } else {
            expect_form(is_token(hint), item, "a text with no white space");
        }
        hints.push_back(hint);
    }
    expect_unique_texts(hints, pointer);
    return hints;
}

static DiscoHints read_disco_hints(yyjson_val *value, const std::string &pointer) {
    Members members =
        expect_object(value, pointer, {"ip_hints", "domain_hints", "geolocation_hints"});
    if (yyjson_obj_size(value) == 0) {
        throw form_error(pointer, "the object has no member");
    }
    DiscoHints hints;
    if (yyjson_val *member = find_member(members, "ip_hints")) {
        hints.ip_hints = read_hints(member, member_pointer(pointer, "ip_hints"), 64, false);
    }
    if (yyjson_val *member = find_member(members, "domain_hints")) {
        hints.domain_hints =
            read_hints(member, member_pointer(pointer, "domain_hints"), 255, false);
    }
    if (yyjson_val *member = find_member(members, "geolocation_hints")) {
        hints.geolocation_hints =
            read_hints(member, member_pointer(pointer, "geolocation_hints"), 255, true);
    }
    return hints;
}

static Scope read_scope(yyjson_val *value, const std::string &pointer) {
    if (!yyjson_is_obj(value)) {
        throw form_error(pointer, "the value is not an object");
    }
    yyjson_val *tag = yyjson_obj_get(value, "match");
    std::string tag_pointer = member_pointer(pointer, "match");
    if (tag == nullptr) {
        throw form_error(pointer, "the member match is necessary");
    }
    std::string word = read_string(tag, tag_pointer, 0, 64);
    if (word == "literal") {
        Members members = expect_object(value, pointer, {"match", "value"});
        std::string text_pointer = member_pointer(pointer, "value");
        std::string text = read_string(expect_member(members, "value"), text_pointer, 1, 255);
        expect_form(is_token(text), text_pointer, "a text with no white space");
        return LiteralScope{.value = text};
    }
    if (word == "regexp") {
        Members members = expect_object(value, pointer, {"match", "pattern"});
        std::string text_pointer = member_pointer(pointer, "pattern");
        std::string text = read_string(expect_member(members, "pattern"), text_pointer, 1, 1024);
        expect_form(is_token(text), text_pointer, "a text with no white space");
        return RegexpScope{.pattern = text};
    }
    throw form_error(tag_pointer, "the match is not literal or regexp");
}

static std::vector<Scope> read_scopes(yyjson_val *value, const std::string &pointer) {
    std::vector<Scope> scopes;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        Scope scope = read_scope(items[i], item_pointer(pointer, i));
        for (const Scope &other : scopes) {
            if (other == scope) {
                throw form_error(pointer, "the list has two equal items");
            }
        }
        scopes.push_back(scope);
    }
    return scopes;
}

static std::string read_node_country(yyjson_val *value, const std::string &pointer) {
    std::string text = read_string(value, pointer, 1, 2);
    bool correct =
        text.size() == 2 && text[0] >= 'A' && text[0] <= 'Z' && text[1] >= 'A' && text[1] <= 'Z';
    expect_form(correct, pointer, "an ISO 3166-1 alpha-2 code");
    return text;
}

static SpEidas read_sp_eidas(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"node_country", "sp_type"});
    if (yyjson_obj_size(value) == 0) {
        throw form_error(pointer, "the object has no member");
    }
    SpEidas eidas;
    if (yyjson_val *member = find_member(members, "node_country")) {
        eidas.node_country = read_node_country(member, member_pointer(pointer, "node_country"));
    }
    if (yyjson_val *member = find_member(members, "sp_type")) {
        std::string type_pointer = member_pointer(pointer, "sp_type");
        eidas.sp_type = sp_type_from_text(read_string(member, type_pointer, 1, 64));
        if (!eidas.sp_type.has_value()) {
            throw form_error(type_pointer, "the SP type is not public or private");
        }
    }
    return eidas;
}

static IdpEidas read_idp_eidas(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"node_country"});
    return {
        .node_country = read_node_country(expect_member(members, "node_country"),
                                          member_pointer(pointer, "node_country")),
    };
}

static AlgorithmSupport read_algorithm_support(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"digest_methods", "signing_methods"});
    if (yyjson_obj_size(value) == 0) {
        throw form_error(pointer, "the object has no member");
    }
    AlgorithmSupport support;
    if (yyjson_val *member = find_member(members, "digest_methods")) {
        std::string list_pointer = member_pointer(pointer, "digest_methods");
        std::vector<std::string> words;
        std::vector<yyjson_val *> items = read_array(member, list_pointer, 1, 8);
        for (size_t i = 0; i < items.size(); i++) {
            std::string item = item_pointer(list_pointer, i);
            std::string word = read_string(items[i], item, 1, 64);
            std::optional<DigestMethod> method = digest_method_from_word(word);
            if (!method.has_value()) {
                throw form_error(item, "the digest is not a word of the list");
            }
            support.digest_methods.push_back(method.value());
            words.push_back(word);
        }
        expect_unique_texts(words, list_pointer);
    }
    if (yyjson_val *member = find_member(members, "signing_methods")) {
        std::string list_pointer = member_pointer(pointer, "signing_methods");
        std::vector<yyjson_val *> items = read_array(member, list_pointer, 1, 16);
        for (size_t i = 0; i < items.size(); i++) {
            std::string item = item_pointer(list_pointer, i);
            Members method =
                expect_object(items[i], item, {"method", "min_key_bits", "max_key_bits"});
            std::string method_pointer = member_pointer(item, "method");
            std::optional<SignatureMethod> signature = signature_method_from_word(
                read_string(expect_member(method, "method"), method_pointer, 1, 64));
            if (!signature.has_value()) {
                throw form_error(method_pointer, "the signing method is not a word of the list");
            }
            SigningMethodSupport entry = {.method = signature.value()};
            if (yyjson_val *bits = find_member(method, "min_key_bits")) {
                entry.min_key_bits =
                    read_integer(bits, member_pointer(item, "min_key_bits"), 256, 16384);
            }
            if (yyjson_val *bits = find_member(method, "max_key_bits")) {
                entry.max_key_bits =
                    read_integer(bits, member_pointer(item, "max_key_bits"), 256, 16384);
            }
            support.signing_methods.push_back(entry);
        }
    }
    return support;
}

static Registration read_registration(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"authority", "instant", "policies"});
    Registration registration = {
        .authority = read_uri(expect_member(members, "authority"),
                              member_pointer(pointer, "authority"), 2048),
    };
    if (yyjson_val *member = find_member(members, "instant")) {
        std::string instant_pointer = member_pointer(pointer, "instant");
        std::string instant = read_string(member, instant_pointer, 1, 20);
        expect_form(is_utc_time(instant), instant_pointer, "a UTC time");
        registration.instant = instant;
    }
    if (yyjson_val *member = find_member(members, "policies")) {
        registration.policies = read_localized_urls(member, member_pointer(pointer, "policies"));
    }
    return registration;
}

static std::vector<ExtensionElement> read_extensions(yyjson_val *value, const std::string &pointer,
                                                     int64_t level);

// An extension element at `level` (1 to 4).
static ExtensionElement read_extension_element(yyjson_val *value, const std::string &pointer,
                                               int64_t level) {
    if (!yyjson_is_obj(value)) {
        throw form_error(pointer, "the value is not an object");
    }
    yyjson_val *tag = yyjson_obj_get(value, "content");
    std::string tag_pointer = member_pointer(pointer, "content");
    if (tag == nullptr) {
        throw form_error(pointer, "the member content is necessary");
    }
    std::string word = read_string(tag, tag_pointer, 0, 64);
    std::vector<std::string_view> permitted = {"content", "namespace", "name", "attributes"};
    if (word == "text") {
        permitted.push_back("text");
    } else if (word == "elements" && level < MAX_EXTENSION_LEVELS) {
        permitted.push_back("elements");
    } else if (word != "empty") {
        throw form_error(tag_pointer, "the content is not a word of the list at this level");
    }
    Members members = expect_object(value, pointer, permitted);

    std::string namespace_pointer = member_pointer(pointer, "namespace");
    std::string namespace_uri =
        read_string(expect_member(members, "namespace"), namespace_pointer, 1, 2048);
    expect_form(is_uri(namespace_uri), namespace_pointer, "an absolute URI");
    if (is_reserved_namespace(namespace_uri)) {
        throw form_error(namespace_pointer, "the namespace is reserved");
    }
    std::string name_pointer = member_pointer(pointer, "name");
    std::string name = read_string(expect_member(members, "name"), name_pointer, 1, 256);
    expect_form(is_extension_name(name), name_pointer, "an XML name with no prefix");

    ExtensionElement element = {.namespace_uri = namespace_uri, .name = name};
    if (yyjson_val *attributes = find_member(members, "attributes")) {
        std::string attributes_pointer = member_pointer(pointer, "attributes");
        if (!yyjson_is_obj(attributes)) {
            throw form_error(attributes_pointer, "the value is not an object");
        }
        size_t size = yyjson_obj_size(attributes);
        if (size < 1 || size > 16) {
            throw form_error(attributes_pointer, "the number of attributes is not permitted");
        }
        yyjson_obj_iter iterator = yyjson_obj_iter_with(attributes);
        for (yyjson_val *key = yyjson_obj_iter_next(&iterator); key != nullptr;
             key = yyjson_obj_iter_next(&iterator)) {
            std::string attribute_name(yyjson_get_str(key), yyjson_get_len(key));
            std::string attribute_pointer = member_pointer(attributes_pointer, attribute_name);
            bool correct_name = character_count(attribute_name) <= 2400 &&
                                is_extension_attribute_name(attribute_name);
            if (!correct_name) {
                throw form_error(attribute_pointer, "the attribute name is not permitted");
            }
            expect_xml_text(attribute_name, attribute_pointer, 2400);
            std::string attribute_value =
                read_string(yyjson_obj_iter_get_val(key), attribute_pointer, 0, 4096);
            expect_form(is_extension_value(attribute_value), attribute_pointer,
                        "a value of an extension");
            element.attributes[attribute_name] = attribute_value;
        }
    }
    if (word == "text") {
        std::string text_pointer = member_pointer(pointer, "text");
        std::string text = read_string(expect_member(members, "text"), text_pointer, 1, 4096);
        expect_form(is_extension_value(text), text_pointer, "a value of an extension");
        element.content = TextContent{.text = text};
    } else if (word == "elements") {
        element.content = ElementsContent{
            .elements = read_extensions(expect_member(members, "elements"),
                                        member_pointer(pointer, "elements"), level + 1),
        };
    } else {
        element.content = EmptyContent{};
    }
    return element;
}

// The list of extension elements at `level`: 1 to 32 elements.
static std::vector<ExtensionElement> read_extensions(yyjson_val *value, const std::string &pointer,
                                                     int64_t level) {
    std::vector<ExtensionElement> elements;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 32);
    for (size_t i = 0; i < items.size(); i++) {
        elements.push_back(read_extension_element(items[i], item_pointer(pointer, i), level));
    }
    return elements;
}

// The lists that conforms_to can be, in the order of the settings.
static std::vector<profiles::Profile> read_conforms_to(yyjson_val *value,
                                                       const std::string &pointer) {
    std::vector<std::vector<profiles::Profile>> permitted = {
        {profiles::Profile::WEB_SSO},
        {profiles::Profile::SAML2INT},
        {profiles::Profile::EIDAS},
        {profiles::Profile::SAML2INT, profiles::Profile::EIDAS},
    };
    if (!yyjson_is_arr(value)) {
        throw form_error(pointer, "the value is not a list");
    }
    std::vector<profiles::Profile> list;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(value);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != nullptr;
         item = yyjson_arr_iter_next(&iterator)) {
        std::optional<profiles::Profile> profile;
        if (yyjson_is_str(item)) {
            profile =
                profiles::from_text(std::string_view(yyjson_get_str(item), yyjson_get_len(item)));
        }
        if (!profile.has_value()) {
            throw form_error(pointer, "the list is not one of the lists of profiles");
        }
        list.push_back(profile.value());
    }
    for (const std::vector<profiles::Profile> &candidate : permitted) {
        if (candidate == list) {
            return list;
        }
    }
    throw form_error(pointer,
                     "the list is not [web_sso], [saml2int], [eidas] or [saml2int, eidas]");
}

static bool names_eidas(const std::vector<profiles::Profile> &conforms_to) {
    for (profiles::Profile profile : conforms_to) {
        if (profile == profiles::Profile::EIDAS) {
            return true;
        }
    }
    return false;
}

// The entity ID. descriptor-ID-01 is the code of an entity ID of more than 1024 bytes
// that the schema accepts, because the schema counts characters.
static std::string read_entity_id(yyjson_val *value) {
    if (yyjson_is_str(value) && yyjson_get_len(value) > MAX_ENTITY_ID_BYTES &&
        character_count(std::string_view(yyjson_get_str(value), yyjson_get_len(value))) <=
            MAX_ENTITY_ID_BYTES) {
        throw DescriptorError{{.code = "descriptor-ID-01",
                               .pointer = "/entity_id",
                               .message = "the entity ID is more than 1024 bytes"}};
    }
    return read_uri(value, "/entity_id", MAX_ENTITY_ID_BYTES);
}

// The members that the two forms of the SAML descriptor have.
static const std::vector<std::string_view> COMMON_MEMBERS = {
    "document",
    "version",
    "protocol",
    "conforms_to",
    "role",
    "entity_id",
    "keys",
    "single_logout_services",
    "name_id_formats",
    "ui_info",
    "eidas",
    "role_extensions",
    "organization",
    "contacts",
    "registration",
    "entity_attributes",
    "algorithm_support",
    "entity_extensions",
};

static SpRole read_sp_role(const Members &members,
                           const std::vector<profiles::Profile> &conforms_to) {
    SpRole role = {
        .authn_requests_signed =
            read_bool(expect_member(members, "authn_requests_signed"), "/authn_requests_signed"),
        .want_assertions_signed =
            read_bool(expect_member(members, "want_assertions_signed"), "/want_assertions_signed"),
        .assertion_consumer_services = read_assertion_consumer_services(
            expect_member(members, "assertion_consumer_services"), "/assertion_consumer_services"),
    };
    if (yyjson_val *member = find_member(members, "attribute_consuming_services")) {
        role.attribute_consuming_services =
            read_attribute_consuming_services(member, "/attribute_consuming_services");
    }
    if (yyjson_val *member = find_member(members, "discovery_responses")) {
        role.discovery_responses = read_discovery_responses(member, "/discovery_responses");
    }
    if (yyjson_val *member = find_member(members, "eidas")) {
        role.eidas = read_sp_eidas(member, "/eidas");
        if (!names_eidas(conforms_to)) {
            throw form_error("/eidas", "a descriptor with the eidas member names eidas in "
                                       "conforms_to");
        }
    }
    return role;
}

static IdpRole read_idp_role(const Members &members,
                             const std::vector<profiles::Profile> &conforms_to) {
    IdpRole role = {
        .want_authn_requests_signed = read_bool(
            expect_member(members, "want_authn_requests_signed"), "/want_authn_requests_signed"),
        .single_sign_on_services = read_single_sign_on_services(
            expect_member(members, "single_sign_on_services"), "/single_sign_on_services"),
    };
    if (yyjson_val *member = find_member(members, "attributes")) {
        role.attributes = read_attributes(member, "/attributes", false);
    }
    if (yyjson_val *member = find_member(members, "scopes")) {
        role.scopes = read_scopes(member, "/scopes");
    }
    if (yyjson_val *member = find_member(members, "disco_hints")) {
        role.disco_hints = read_disco_hints(member, "/disco_hints");
    }
    if (yyjson_val *member = find_member(members, "eidas")) {
        role.eidas = read_idp_eidas(member, "/eidas");
        if (!names_eidas(conforms_to)) {
            throw form_error("/eidas", "a descriptor with the eidas member names eidas in "
                                       "conforms_to");
        }
    }
    return role;
}

// The SAML form of the descriptor, after the check of `document`, `version` and
// `protocol`.
static SamlDescriptor read_saml_descriptor(yyjson_val *root) {
    yyjson_val *role_value = yyjson_obj_get(root, "role");
    if (role_value == nullptr) {
        throw form_error("", "the member role is necessary");
    }
    std::optional<Role> role = role_from_text(read_string(role_value, "/role", 0, 64));
    if (!role.has_value()) {
        throw form_error("/role", "the role is not sp or idp");
    }
    std::vector<std::string_view> permitted = COMMON_MEMBERS;
    if (role.value() == Role::SP) {
        for (std::string_view name :
             {"authn_requests_signed", "want_assertions_signed", "assertion_consumer_services",
              "attribute_consuming_services", "discovery_responses"}) {
            permitted.push_back(name);
        }
    } else {
        for (std::string_view name : {"want_authn_requests_signed", "single_sign_on_services",
                                      "attributes", "scopes", "disco_hints"}) {
            permitted.push_back(name);
        }
    }
    Members members = expect_object(root, "", permitted);

    SamlDescriptor descriptor = {
        .conforms_to = read_conforms_to(expect_member(members, "conforms_to"), "/conforms_to"),
        .entity_id = read_entity_id(expect_member(members, "entity_id")),
        .keys = read_keys(expect_member(members, "keys"), "/keys"),
    };
    if (role.value() == Role::SP) {
        descriptor.role = read_sp_role(members, descriptor.conforms_to);
    } else {
        descriptor.role = read_idp_role(members, descriptor.conforms_to);
    }
    if (yyjson_val *member = find_member(members, "single_logout_services")) {
        descriptor.single_logout_services =
            read_single_logout_services(member, "/single_logout_services");
    }
    if (yyjson_val *member = find_member(members, "name_id_formats")) {
        std::vector<yyjson_val *> items = read_array(member, "/name_id_formats", 1, 16);
        for (size_t i = 0; i < items.size(); i++) {
            descriptor.name_id_formats.push_back(
                read_uri(items[i], item_pointer("/name_id_formats", i), 2048));
        }
        expect_unique_texts(descriptor.name_id_formats, "/name_id_formats");
    }
    if (yyjson_val *member = find_member(members, "ui_info")) {
        descriptor.ui_info = read_ui_info(member, "/ui_info");
    }
    if (yyjson_val *member = find_member(members, "role_extensions")) {
        descriptor.role_extensions = read_extensions(member, "/role_extensions", 1);
    }
    if (yyjson_val *member = find_member(members, "organization")) {
        descriptor.organization = read_organization(member, "/organization");
    }
    if (yyjson_val *member = find_member(members, "contacts")) {
        std::vector<yyjson_val *> items = read_array(member, "/contacts", 1, 32);
        for (size_t i = 0; i < items.size(); i++) {
            descriptor.contacts.push_back(read_contact(items[i], item_pointer("/contacts", i)));
        }
    }
    if (yyjson_val *member = find_member(members, "registration")) {
        descriptor.registration = read_registration(member, "/registration");
    }
    if (yyjson_val *member = find_member(members, "entity_attributes")) {
        descriptor.entity_attributes = read_attributes(member, "/entity_attributes", true);
    }
    if (yyjson_val *member = find_member(members, "algorithm_support")) {
        descriptor.algorithm_support = read_algorithm_support(member, "/algorithm_support");
    }
    if (yyjson_val *member = find_member(members, "entity_extensions")) {
        descriptor.entity_extensions = read_extensions(member, "/entity_extensions", 1);
    }
    return descriptor;
}

// ---- Strict JSON ----

static DescriptorError strict_error(const std::string &message) {
    return DescriptorError{{.code = CODE_JSON_STRICT, .pointer = "", .message = message}};
}

// The deepest level of brackets in a JSON text. It reads the bytes and builds nothing.
// Brackets in a string do not count.
static size_t json_depth(std::string_view text) {
    size_t depth = 0;
    size_t deepest = 0;
    bool in_string = false;
    bool escaped = false;
    for (char character : text) {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (character == '\\') {
                escaped = true;
            } else if (character == '"') {
                in_string = false;
            }
            continue;
        }
        if (character == '"') {
            in_string = true;
        } else if (character == '{' || character == '[') {
            depth = depth + 1;
            if (depth > deepest) {
                deepest = depth;
            }
        } else if ((character == '}' || character == ']') && depth > 0) {
            depth = depth - 1;
        }
    }
    return deepest;
}

// Throws descriptor-JSON-01 if an object of the value, at each level, has a member two
// times. A JSON library keeps one of two equal members and says nothing. The function
// calls itself for each level; json_depth limits the levels.
static void expect_no_duplicate_members(yyjson_val *value, const std::string &pointer) {
    if (yyjson_is_arr(value)) {
        size_t index = 0;
        yyjson_arr_iter iterator = yyjson_arr_iter_with(value);
        for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != nullptr;
             item = yyjson_arr_iter_next(&iterator)) {
            expect_no_duplicate_members(item, item_pointer(pointer, index));
            index = index + 1;
        }
        return;
    }
    if (!yyjson_is_obj(value)) {
        return;
    }
    std::set<std::string> names;
    yyjson_obj_iter iterator = yyjson_obj_iter_with(value);
    for (yyjson_val *key = yyjson_obj_iter_next(&iterator); key != nullptr;
         key = yyjson_obj_iter_next(&iterator)) {
        std::string name(yyjson_get_str(key), yyjson_get_len(key));
        std::string place = member_pointer(pointer, name);
        if (!names.insert(name).second) {
            throw DescriptorError{{.code = CODE_JSON_STRICT,
                                   .pointer = place,
                                   .message = "the member is there two times in one object"}};
        }
        expect_no_duplicate_members(yyjson_obj_iter_get_val(key), place);
    }
}

SamlDescriptor decode_descriptor(std::string_view text) {
    if (text.size() > MAX_METADATA_BYTES) {
        throw strict_error("the descriptor is more than 1 MiB");
    }
    if (json_depth(text) > MAX_JSON_DEPTH) {
        throw strict_error("the descriptor has more than 64 levels");
    }
    // The flags 0: strict JSON. No comment, no data after the value, UTF-8 only.
    JsonDoc document(yyjson_read(text.data(), text.size(), 0));
    if (document == nullptr) {
        throw strict_error("the descriptor is not strict JSON in UTF-8");
    }
    yyjson_val *root = yyjson_doc_get_root(document.get());
    expect_no_duplicate_members(root, "");
    if (!yyjson_is_obj(root)) {
        throw form_error("", "the document is not an object");
    }

    // `document`, `version` and `protocol`, in this order: each is one comparison.
    yyjson_val *document_word = yyjson_obj_get(root, "document");
    if (document_word == nullptr) {
        throw form_error("", "the member document is necessary");
    }
    if (read_string(document_word, "/document", 0, 2048) != DOCUMENT_WORD) {
        throw DescriptorError{{.code = CODE_VERSION,
                               .pointer = "/document",
                               .message = "the document is not a saml-glovebox-descriptor"}};
    }
    yyjson_val *version = yyjson_obj_get(root, "version");
    if (version == nullptr) {
        throw form_error("", "the member version is necessary");
    }
    if (!yyjson_is_int(version)) {
        throw form_error("/version", "the value is not an integer");
    }
    if (!yyjson_is_uint(version) ||
        yyjson_get_uint(version) != static_cast<uint64_t>(DESCRIPTOR_VERSION)) {
        throw DescriptorError{{.code = CODE_VERSION,
                               .pointer = "/version",
                               .message = "this executable reads the version 1 of the descriptor"}};
    }
    yyjson_val *protocol = yyjson_obj_get(root, "protocol");
    if (protocol == nullptr) {
        throw form_error("", "the member protocol is necessary");
    }
    if (read_string(protocol, "/protocol", 0, 2048) != PROTOCOL_SAML) {
        throw DescriptorError{{.code = CODE_PROTOCOL,
                               .pointer = "/protocol",
                               .message = "this executable serves the protocol saml only"}};
    }
    return read_saml_descriptor(root);
}

// ---- Encoding ----

static void put_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                     const std::string &text) {
    yyjson_mut_obj_add_strncpy(doc, object, name, text.data(), text.size());
}

static void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                              const std::optional<std::string> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value());
    }
}

static void put_word(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                     std::string_view word) {
    yyjson_mut_obj_add_strncpy(doc, object, name, word.data(), word.size());
}

static void append_text(yyjson_mut_doc *doc, yyjson_mut_val *array, std::string_view text) {
    yyjson_mut_arr_add_strncpy(doc, array, text.data(), text.size());
}

// A member that is a list of texts. A list with no item is not written.
static void put_texts(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                      const std::vector<std::string> &texts) {
    if (texts.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, name);
    for (const std::string &text : texts) {
        append_text(doc, array, text);
    }
}

static void put_localized_texts(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                                const std::vector<LocalizedText> &texts) {
    if (texts.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, name);
    for (const LocalizedText &text : texts) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, item, "lang", text.lang);
        put_text(doc, item, "text", text.text);
    }
}

static void put_localized_urls(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                               const std::vector<LocalizedUrl> &urls) {
    if (urls.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, name);
    for (const LocalizedUrl &url : urls) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, item, "lang", url.lang);
        put_text(doc, item, "url", url.url);
    }
}

static void put_attribute_values(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                 const std::vector<DescriptorAttributeValue> &values) {
    if (values.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "values");
    for (const DescriptorAttributeValue &value : values) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        if (const TextValue *text = std::get_if<TextValue>(&value)) {
            put_word(doc, item, "type", "text");
            put_text(doc, item, "text", text->text);
            continue;
        }
        const TypedTextValue &typed = std::get<TypedTextValue>(value);
        put_word(doc, item, "type", "typed_text");
        yyjson_mut_val *type = yyjson_mut_obj_add_obj(doc, item, "xsi_type");
        put_word(doc, type, "namespace", NS_XML_SCHEMA);
        put_word(doc, type, "name", xsi_type_name(typed.xsi_type));
        put_text(doc, item, "text", typed.text);
    }
}

static void put_attributes(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                           const std::vector<DescriptorAttribute> &attributes) {
    if (attributes.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, name);
    for (const DescriptorAttribute &attribute : attributes) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, item, "name", attribute.name);
        put_optional_text(doc, item, "name_format", attribute.name_format);
        put_optional_text(doc, item, "friendly_name", attribute.friendly_name);
        put_attribute_values(doc, item, attribute.values);
    }
}

static yyjson_mut_val *encode_certificate(yyjson_mut_doc *doc, const CertificateSource &source) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (const CertificateFile *file = std::get_if<CertificateFile>(&source)) {
        put_word(doc, object, "source", "file");
        put_text(doc, object, "path", file->path);
        return object;
    }
    put_word(doc, object, "source", "inline");
    put_text(doc, object, "der_base64", std::get<CertificateInline>(source).der_base64);
    return object;
}

static void put_encryption_methods(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                   const DescriptorKey &key) {
    std::vector<EncryptionMethod> content = key_content_encryption_methods(key);
    if (!content.empty()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "content_encryption_methods");
        for (EncryptionMethod method : content) {
            append_text(doc, array, encryption_method_word(method));
        }
    }
    std::vector<KeyTransportAlgorithm> transport = key_transport_methods(key);
    if (!transport.empty()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "key_transport_methods");
        for (KeyTransportAlgorithm method : transport) {
            append_text(doc, array, key_transport_text(method));
        }
    }
}

static yyjson_mut_val *encode_key(yyjson_mut_doc *doc, const DescriptorKey &key) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (std::holds_alternative<SigningKey>(key)) {
        put_word(doc, object, "use", "signing");
    } else if (std::holds_alternative<EncryptionKey>(key)) {
        put_word(doc, object, "use", "encryption");
    } else {
        put_word(doc, object, "use", "signing_and_encryption");
    }
    yyjson_mut_obj_add_val(doc, object, "certificate",
                           encode_certificate(doc, key_certificate(key)));
    put_encryption_methods(doc, object, key);
    return object;
}

static void put_single_logout_services(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                       const std::vector<SingleLogoutService> &services) {
    if (services.empty()) {
        return;
    }
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "single_logout_services");
    for (const SingleLogoutService &service : services) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        put_word(doc, item, "binding", binding_text(service.binding));
        put_text(doc, item, "location", service.location);
        put_optional_text(doc, item, "response_location", service.response_location);
    }
}

static yyjson_mut_val *encode_ui_info(yyjson_mut_doc *doc, const UiInfo &info) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_localized_texts(doc, object, "display_names", info.display_names);
    put_localized_texts(doc, object, "descriptions", info.descriptions);
    if (!info.keywords.empty()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "keywords");
        for (const Keywords &keywords : info.keywords) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            put_text(doc, item, "lang", keywords.lang);
            put_texts(doc, item, "words", keywords.words);
        }
    }
    put_localized_urls(doc, object, "information_urls", info.information_urls);
    put_localized_urls(doc, object, "privacy_statement_urls", info.privacy_statement_urls);
    if (!info.logos.empty()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "logos");
        for (const Logo &logo : info.logos) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            put_text(doc, item, "url", logo.url);
            yyjson_mut_obj_add_int(doc, item, "width_pixels", logo.width_pixels);
            yyjson_mut_obj_add_int(doc, item, "height_pixels", logo.height_pixels);
            put_optional_text(doc, item, "lang", logo.lang);
        }
    }
    return object;
}

// The function calls itself for each level: the decoder limits the levels to 4.
static yyjson_mut_val *encode_extensions(yyjson_mut_doc *doc,
                                         const std::vector<ExtensionElement> &elements) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const ExtensionElement &element : elements) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
        if (std::holds_alternative<EmptyContent>(element.content)) {
            put_word(doc, item, "content", "empty");
        } else if (std::holds_alternative<TextContent>(element.content)) {
            put_word(doc, item, "content", "text");
        } else {
            put_word(doc, item, "content", "elements");
        }
        put_text(doc, item, "namespace", element.namespace_uri);
        put_text(doc, item, "name", element.name);
        if (!element.attributes.empty()) {
            yyjson_mut_val *attributes = yyjson_mut_obj_add_obj(doc, item, "attributes");
            for (const std::pair<const std::string, std::string> &attribute : element.attributes) {
                yyjson_mut_obj_add(
                    attributes,
                    yyjson_mut_strncpy(doc, attribute.first.data(), attribute.first.size()),
                    yyjson_mut_strncpy(doc, attribute.second.data(), attribute.second.size()));
            }
        }
        if (const TextContent *text = std::get_if<TextContent>(&element.content)) {
            put_text(doc, item, "text", text->text);
        }
        if (const ElementsContent *children = std::get_if<ElementsContent>(&element.content)) {
            yyjson_mut_obj_add_val(doc, item, "elements",
                                   encode_extensions(doc, children->elements));
        }
    }
    return array;
}

static void put_sp_role(yyjson_mut_doc *doc, yyjson_mut_val *root, const SpRole &role) {
    yyjson_mut_obj_add_bool(doc, root, "authn_requests_signed", role.authn_requests_signed);
    yyjson_mut_obj_add_bool(doc, root, "want_assertions_signed", role.want_assertions_signed);
}

static void put_sp_endpoints(yyjson_mut_doc *doc, yyjson_mut_val *root, const SpRole &role) {
    yyjson_mut_val *services = yyjson_mut_obj_add_obj(doc, root, "assertion_consumer_services");
    yyjson_mut_obj_add_int(doc, services, "default_index",
                           role.assertion_consumer_services.default_index);
    yyjson_mut_val *endpoints = yyjson_mut_obj_add_arr(doc, services, "endpoints");
    for (const AssertionConsumerService &endpoint : role.assertion_consumer_services.endpoints) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, endpoints);
        yyjson_mut_obj_add_int(doc, item, "index", endpoint.index);
        put_word(doc, item, "binding", binding_text(Binding::POST));
        put_text(doc, item, "location", endpoint.location);
    }
}

static void put_sp_members(yyjson_mut_doc *doc, yyjson_mut_val *root, const SpRole &role) {
    if (role.attribute_consuming_services.has_value()) {
        const AttributeConsumingServices &value = role.attribute_consuming_services.value();
        yyjson_mut_val *services =
            yyjson_mut_obj_add_obj(doc, root, "attribute_consuming_services");
        yyjson_mut_obj_add_int(doc, services, "default_index", value.default_index);
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, services, "services");
        for (const AttributeConsumingService &service : value.services) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            yyjson_mut_obj_add_int(doc, item, "index", service.index);
            put_localized_texts(doc, item, "names", service.names);
            put_localized_texts(doc, item, "descriptions", service.descriptions);
            yyjson_mut_val *requested = yyjson_mut_obj_add_arr(doc, item, "requested_attributes");
            for (const RequestedAttribute &attribute : service.requested_attributes) {
                yyjson_mut_val *entry = yyjson_mut_arr_add_obj(doc, requested);
                put_text(doc, entry, "name", attribute.name);
                put_optional_text(doc, entry, "name_format", attribute.name_format);
                put_optional_text(doc, entry, "friendly_name", attribute.friendly_name);
                yyjson_mut_obj_add_bool(doc, entry, "is_required", attribute.is_required);
                put_attribute_values(doc, entry, attribute.values);
            }
        }
    }
    if (role.discovery_responses.has_value()) {
        const DiscoveryResponses &value = role.discovery_responses.value();
        yyjson_mut_val *responses = yyjson_mut_obj_add_obj(doc, root, "discovery_responses");
        yyjson_mut_obj_add_int(doc, responses, "default_index", value.default_index);
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, responses, "endpoints");
        for (const DiscoveryResponse &endpoint : value.endpoints) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            yyjson_mut_obj_add_int(doc, item, "index", endpoint.index);
            put_text(doc, item, "location", endpoint.location);
        }
    }
    if (role.eidas.has_value()) {
        yyjson_mut_val *eidas = yyjson_mut_obj_add_obj(doc, root, "eidas");
        put_optional_text(doc, eidas, "node_country", role.eidas.value().node_country);
        if (role.eidas.value().sp_type.has_value()) {
            put_word(doc, eidas, "sp_type", sp_type_text(role.eidas.value().sp_type.value()));
        }
    }
}

static void put_idp_members(yyjson_mut_doc *doc, yyjson_mut_val *root, const IdpRole &role) {
    put_attributes(doc, root, "attributes", role.attributes);
    if (!role.scopes.empty()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, root, "scopes");
        for (const Scope &scope : role.scopes) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            if (const LiteralScope *literal = std::get_if<LiteralScope>(&scope)) {
                put_word(doc, item, "match", "literal");
                put_text(doc, item, "value", literal->value);
            } else {
                put_word(doc, item, "match", "regexp");
                put_text(doc, item, "pattern", std::get<RegexpScope>(scope).pattern);
            }
        }
    }
    if (role.disco_hints.has_value()) {
        yyjson_mut_val *hints = yyjson_mut_obj_add_obj(doc, root, "disco_hints");
        put_texts(doc, hints, "ip_hints", role.disco_hints.value().ip_hints);
        put_texts(doc, hints, "domain_hints", role.disco_hints.value().domain_hints);
        put_texts(doc, hints, "geolocation_hints", role.disco_hints.value().geolocation_hints);
    }
    if (role.eidas.has_value()) {
        yyjson_mut_val *eidas = yyjson_mut_obj_add_obj(doc, root, "eidas");
        put_text(doc, eidas, "node_country", role.eidas.value().node_country);
    }
}

std::string encode_descriptor(const SamlDescriptor &descriptor) {
    JsonMutDoc document(yyjson_mut_doc_new(nullptr));
    yyjson_mut_doc *doc = document.get();
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    put_word(doc, root, "document", DOCUMENT_WORD);
    yyjson_mut_obj_add_int(doc, root, "version", DESCRIPTOR_VERSION);
    put_word(doc, root, "protocol", PROTOCOL_SAML);
    yyjson_mut_val *conforms_to = yyjson_mut_obj_add_arr(doc, root, "conforms_to");
    for (profiles::Profile profile : descriptor.conforms_to) {
        append_text(doc, conforms_to, profiles::name(profile));
    }
    put_word(doc, root, "role", role_text(descriptor_role(descriptor)));
    put_text(doc, root, "entity_id", descriptor.entity_id);

    const SpRole *sp = std::get_if<SpRole>(&descriptor.role);
    const IdpRole *idp = std::get_if<IdpRole>(&descriptor.role);
    if (sp != nullptr) {
        put_sp_role(doc, root, *sp);
    } else {
        yyjson_mut_obj_add_bool(doc, root, "want_authn_requests_signed",
                                idp->want_authn_requests_signed);
    }
    yyjson_mut_val *keys = yyjson_mut_obj_add_arr(doc, root, "keys");
    for (const DescriptorKey &key : descriptor.keys) {
        yyjson_mut_arr_append(keys, encode_key(doc, key));
    }
    if (sp != nullptr) {
        put_sp_endpoints(doc, root, *sp);
    } else {
        yyjson_mut_val *services = yyjson_mut_obj_add_arr(doc, root, "single_sign_on_services");
        for (const SingleSignOnService &service : idp->single_sign_on_services) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, services);
            put_word(doc, item, "binding", binding_text(service.binding));
            put_text(doc, item, "location", service.location);
        }
    }
    put_single_logout_services(doc, root, descriptor.single_logout_services);
    put_texts(doc, root, "name_id_formats", descriptor.name_id_formats);
    if (descriptor.ui_info.has_value()) {
        yyjson_mut_obj_add_val(doc, root, "ui_info",
                               encode_ui_info(doc, descriptor.ui_info.value()));
    }
    if (sp != nullptr) {
        put_sp_members(doc, root, *sp);
    } else {
        put_idp_members(doc, root, *idp);
    }
    if (!descriptor.role_extensions.empty()) {
        yyjson_mut_obj_add_val(doc, root, "role_extensions",
                               encode_extensions(doc, descriptor.role_extensions));
    }
    if (descriptor.organization.has_value()) {
        yyjson_mut_val *organization = yyjson_mut_obj_add_obj(doc, root, "organization");
        put_localized_texts(doc, organization, "names", descriptor.organization.value().names);
        put_localized_texts(doc, organization, "display_names",
                            descriptor.organization.value().display_names);
        put_localized_urls(doc, organization, "urls", descriptor.organization.value().urls);
    }
    if (!descriptor.contacts.empty()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, root, "contacts");
        for (const Contact &contact : descriptor.contacts) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
            put_word(doc, item, "type", contact_type_text(contact.type));
            put_optional_text(doc, item, "company", contact.company);
            put_optional_text(doc, item, "given_name", contact.given_name);
            put_optional_text(doc, item, "sur_name", contact.sur_name);
            put_texts(doc, item, "email_addresses", contact.email_addresses);
            put_texts(doc, item, "telephone_numbers", contact.telephone_numbers);
        }
    }
    if (descriptor.registration.has_value()) {
        const Registration &value = descriptor.registration.value();
        yyjson_mut_val *registration = yyjson_mut_obj_add_obj(doc, root, "registration");
        put_text(doc, registration, "authority", value.authority);
        put_optional_text(doc, registration, "instant", value.instant);
        put_localized_urls(doc, registration, "policies", value.policies);
    }
    put_attributes(doc, root, "entity_attributes", descriptor.entity_attributes);
    if (descriptor.algorithm_support.has_value()) {
        const AlgorithmSupport &value = descriptor.algorithm_support.value();
        yyjson_mut_val *support = yyjson_mut_obj_add_obj(doc, root, "algorithm_support");
        if (!value.digest_methods.empty()) {
            yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, support, "digest_methods");
            for (DigestMethod method : value.digest_methods) {
                append_text(doc, array, digest_method_word(method));
            }
        }
        if (!value.signing_methods.empty()) {
            yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, support, "signing_methods");
            for (const SigningMethodSupport &method : value.signing_methods) {
                yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, array);
                put_word(doc, item, "method", signature_method_word(method.method));
                if (method.min_key_bits.has_value()) {
                    yyjson_mut_obj_add_int(doc, item, "min_key_bits", method.min_key_bits.value());
                }
                if (method.max_key_bits.has_value()) {
                    yyjson_mut_obj_add_int(doc, item, "max_key_bits", method.max_key_bits.value());
                }
            }
        }
    }
    if (!descriptor.entity_extensions.empty()) {
        yyjson_mut_obj_add_val(doc, root, "entity_extensions",
                               encode_extensions(doc, descriptor.entity_extensions));
    }

    MallocText text(yyjson_mut_write(doc, YYJSON_WRITE_PRETTY_TWO_SPACES, nullptr));
    if (text == nullptr) {
        throw std::runtime_error("the JSON of the descriptor cannot be written");
    }
    return std::string(text.get()) + "\n";
}

} // namespace json
