#include "descriptor.hpp"
#include "descriptor_members.hpp"

#include <cstdint>
#include <set>
#include <stdexcept>

#include <yyjson.h>

#include "../descriptor_forms.hpp"
#include "../handles.hpp"
#include "../limits.hpp"

namespace json {

static const char CODE_JSON_STRICT[] = "descriptor-JSON-01";
static const char CODE_FORM[] = "descriptor-JSON-02";
static const char CODE_VERSION[] = "descriptor-VERSION-01";
static const char CODE_PROTOCOL[] = "descriptor-PROTOCOL-01";

static const char DOCUMENT_WORD[] = "saml-glovebox-descriptor";
static const char PROTOCOL_SAML[] = "saml";

static const char NS_XML_SCHEMA[] = "http://www.w3.org/2001/XMLSchema";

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

// ---- Forms of texts that only the decoder checks ----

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

static bool is_base64_character(char character) {
    return (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
           (character >= '0' && character <= '9') || character == '+' || character == '/';
}

// The base64 text of DER bytes, with no white space: groups of four characters, the last
// group with "=" or "==" at its end or with none, and one group at least that has no "=".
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
        std::vector<std::string> addresses;
        std::vector<yyjson_val *> items = read_array(member, list_pointer, 1, 8);
        for (size_t i = 0; i < items.size(); i++) {
            std::string item = item_pointer(list_pointer, i);
            std::string address = read_string(items[i], item, 1, 1024);
            expect_form(is_mailto(address), item, "a mailto: URI");
            addresses.push_back(address);
        }
        expect_unique_texts(addresses, list_pointer);
        contact.email_addresses = addresses;
    }
    if (yyjson_val *member = find_member(members, "telephone_numbers")) {
        std::string list_pointer = member_pointer(pointer, "telephone_numbers");
        std::vector<std::string> numbers = read_text_list(member, list_pointer, 8, 2048);
        expect_unique_texts(numbers, list_pointer);
        contact.telephone_numbers = numbers;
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
            .xsi_type = {.namespace_uri = XsiNamespace::XML_SCHEMA, .name = xsi_type.value()},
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

// The members `name`, `name_format` and `friendly_name` of a saml:Attribute.
struct AttributeNames {
    std::string name;
    std::optional<std::string> name_format;
    std::optional<std::string> friendly_name;
};

static AttributeNames read_attribute_names(const Members &members) {
    const std::string &pointer = members.pointer;
    AttributeNames names = {
        .name = read_text(expect_member(members, "name"), member_pointer(pointer, "name"), 2048),
    };
    if (yyjson_val *member = find_member(members, "name_format")) {
        names.name_format = read_uri(member, member_pointer(pointer, "name_format"), 2048);
    }
    if (yyjson_val *member = find_member(members, "friendly_name")) {
        names.friendly_name = read_text(member, member_pointer(pointer, "friendly_name"), 2048);
    }
    return names;
}

// An item of entity_attributes: the values are necessary.
static DescriptorAttribute read_entity_attribute(yyjson_val *value, const std::string &pointer) {
    Members members =
        expect_object(value, pointer, {"name", "name_format", "friendly_name", "values"});
    AttributeNames names = read_attribute_names(members);
    yyjson_val *values = find_member(members, "values");
    if (values == nullptr) {
        throw form_error(pointer, "the member values is necessary");
    }
    return {
        .name = names.name,
        .name_format = names.name_format,
        .friendly_name = names.friendly_name,
        .values = read_attribute_values(values, member_pointer(pointer, "values")),
    };
}

static std::vector<DescriptorAttribute> read_entity_attributes(yyjson_val *value,
                                                               const std::string &pointer) {
    std::vector<DescriptorAttribute> attributes;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        attributes.push_back(read_entity_attribute(items[i], item_pointer(pointer, i)));
    }
    return attributes;
}

// An item of `attributes` of an identity provider: the values are optional.
static AttributeDeclaration read_attribute_declaration(yyjson_val *value,
                                                       const std::string &pointer) {
    Members members =
        expect_object(value, pointer, {"name", "name_format", "friendly_name", "values"});
    AttributeNames names = read_attribute_names(members);
    AttributeDeclaration attribute = {
        .name = names.name,
        .name_format = names.name_format,
        .friendly_name = names.friendly_name,
    };
    if (yyjson_val *member = find_member(members, "values")) {
        attribute.values = read_attribute_values(member, member_pointer(pointer, "values"));
    }
    return attribute;
}

static std::vector<AttributeDeclaration> read_attribute_declarations(yyjson_val *value,
                                                                     const std::string &pointer) {
    std::vector<AttributeDeclaration> attributes;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        attributes.push_back(read_attribute_declaration(items[i], item_pointer(pointer, i)));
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

// The word of a binding: "post" or "redirect".
static Binding read_binding(yyjson_val *value, const std::string &pointer) {
    std::optional<Binding> binding = binding_from_text(read_string(value, pointer, 1, 64));
    if (!binding.has_value()) {
        throw form_error(pointer, "the binding is not post or redirect");
    }
    return binding.value();
}

// The binding of an assertion consumer service: the schema has "post" only.
static AssertionConsumerBinding read_post_binding(yyjson_val *value, const std::string &pointer) {
    if (read_binding(value, pointer) != Binding::POST) {
        throw form_error(pointer, "the binding is not post");
    }
    return AssertionConsumerBinding::POST;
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
        AssertionConsumerBinding binding =
            read_post_binding(expect_member(endpoint, "binding"), member_pointer(item, "binding"));
        services.endpoints.push_back({
            .index = read_index(expect_member(endpoint, "index"), member_pointer(item, "index")),
            .binding = binding,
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
            .binding =
                read_binding(expect_member(endpoint, "binding"), member_pointer(item, "binding")),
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
            .binding =
                read_binding(expect_member(endpoint, "binding"), member_pointer(item, "binding")),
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

static DescriptorCertificate read_certificate(yyjson_val *value, const std::string &pointer) {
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
    DescriptorCertificate certificate = read_certificate(expect_member(members, "certificate"),
                                                         member_pointer(pointer, "certificate"));
    std::optional<std::vector<EncryptionMethod>> content;
    if (yyjson_val *member = find_member(members, "content_encryption_methods")) {
        content = read_content_encryption_methods(
            member, member_pointer(pointer, "content_encryption_methods"));
    }
    std::optional<std::vector<KeyTransportAlgorithm>> transport;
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
        std::vector<Keywords> keywords;
        std::vector<yyjson_val *> items = read_array(member, list_pointer, 1, 32);
        for (size_t i = 0; i < items.size(); i++) {
            keywords.push_back(read_keywords(items[i], item_pointer(list_pointer, i)));
        }
        info.keywords = keywords;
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
        std::vector<Logo> logos;
        std::vector<yyjson_val *> items = read_array(member, list_pointer, 1, 16);
        for (size_t i = 0; i < items.size(); i++) {
            logos.push_back(read_logo(items[i], item_pointer(list_pointer, i)));
        }
        info.logos = logos;
    }
    return info;
}

// The form of a hint: a text with no white space, or an absolute URI.
enum class HintForm : std::uint8_t {
    TOKEN,
    URI,
};

// A list of hints: each one of 1 to `maximum_length` characters, with the form `form`.
static std::vector<std::string> read_hints(yyjson_val *value, const std::string &pointer,
                                           size_t maximum_length, HintForm form) {
    std::vector<std::string> hints;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        std::string hint = read_string(items[i], item, 1, maximum_length);
        switch (form) {
        case HintForm::TOKEN:
            expect_form(is_token(hint), item, "a text with no white space");
            break;
        case HintForm::URI:
            expect_form(is_uri(hint), item, "an absolute URI");
            break;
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
        hints.ip_hints =
            read_hints(member, member_pointer(pointer, "ip_hints"), 64, HintForm::TOKEN);
    }
    if (yyjson_val *member = find_member(members, "domain_hints")) {
        hints.domain_hints =
            read_hints(member, member_pointer(pointer, "domain_hints"), 255, HintForm::TOKEN);
    }
    if (yyjson_val *member = find_member(members, "geolocation_hints")) {
        hints.geolocation_hints =
            read_hints(member, member_pointer(pointer, "geolocation_hints"), 255, HintForm::URI);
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

static std::vector<SigningMethodSupport> read_signing_methods(yyjson_val *value,
                                                              const std::string &pointer) {
    std::vector<SigningMethodSupport> methods;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 16);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        Members method = expect_object(items[i], item, {"method", "min_key_bits", "max_key_bits"});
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
        methods.push_back(entry);
    }
    return methods;
}

static AlgorithmSupport read_algorithm_support(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"digest_methods", "signing_methods"});
    if (yyjson_obj_size(value) == 0) {
        throw form_error(pointer, "the object has no member");
    }
    AlgorithmSupport support;
    if (yyjson_val *member = find_member(members, "digest_methods")) {
        std::string list_pointer = member_pointer(pointer, "digest_methods");
        std::vector<DigestMethod> methods;
        std::vector<std::string> words;
        std::vector<yyjson_val *> items = read_array(member, list_pointer, 1, 8);
        for (size_t i = 0; i < items.size(); i++) {
            std::string item = item_pointer(list_pointer, i);
            std::string word = read_string(items[i], item, 1, 64);
            std::optional<DigestMethod> method = digest_method_from_word(word);
            if (!method.has_value()) {
                throw form_error(item, "the digest is not a word of the list");
            }
            methods.push_back(method.value());
            words.push_back(word);
        }
        expect_unique_texts(words, list_pointer);
        support.digest_methods = methods;
    }
    if (yyjson_val *member = find_member(members, "signing_methods")) {
        support.signing_methods =
            read_signing_methods(member, member_pointer(pointer, "signing_methods"));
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

// ---- Extension elements: one function for each of the four levels ----

// The members of an extension element that each level has, and its `text` if the tag is
// "text".
struct ExtensionParts {
    ExtensionContent content = ExtensionContent::EMPTY;
    std::string namespace_uri;
    std::string name;
    std::optional<ExtensionAttributes> attributes;
    std::string text;
    Members members = {.object = nullptr, .pointer = ""};
};

// The members of an extension element that each level has. `levels_below` is the number
// of levels that can be below the element: with 0, the tag "elements" is not permitted.
static ExtensionParts read_extension_parts(yyjson_val *value, const std::string &pointer,
                                           int64_t levels_below) {
    if (!yyjson_is_obj(value)) {
        throw form_error(pointer, "the value is not an object");
    }
    yyjson_val *tag = yyjson_obj_get(value, "content");
    std::string tag_pointer = member_pointer(pointer, "content");
    if (tag == nullptr) {
        throw form_error(pointer, "the member content is necessary");
    }
    std::string word = read_string(tag, tag_pointer, 0, 64);
    ExtensionParts parts;
    std::vector<std::string_view> permitted = {"content", "namespace", "name", "attributes"};
    if (word == "text") {
        parts.content = ExtensionContent::TEXT;
        permitted.push_back("text");
    } else if (word == "elements" && levels_below > 0) {
        parts.content = ExtensionContent::ELEMENTS;
        permitted.push_back("elements");
    } else if (word != "empty") {
        throw form_error(tag_pointer, "the content is not a word of the list at this level");
    }
    parts.members = expect_object(value, pointer, permitted);

    std::string namespace_pointer = member_pointer(pointer, "namespace");
    parts.namespace_uri =
        read_string(expect_member(parts.members, "namespace"), namespace_pointer, 1, 2048);
    expect_form(is_uri(parts.namespace_uri), namespace_pointer, "an absolute URI");
    if (is_reserved_namespace(parts.namespace_uri)) {
        throw form_error(namespace_pointer, "the namespace is reserved");
    }
    std::string name_pointer = member_pointer(pointer, "name");
    parts.name = read_string(expect_member(parts.members, "name"), name_pointer, 1, 256);
    expect_form(is_extension_name(parts.name), name_pointer, "an XML name with no prefix");

    if (yyjson_val *attributes = find_member(parts.members, "attributes")) {
        std::string attributes_pointer = member_pointer(pointer, "attributes");
        if (!yyjson_is_obj(attributes)) {
            throw form_error(attributes_pointer, "the value is not an object");
        }
        size_t size = yyjson_obj_size(attributes);
        if (size < 1 || size > 16) {
            throw form_error(attributes_pointer, "the number of attributes is not permitted");
        }
        ExtensionAttributes map;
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
            map[attribute_name] = attribute_value;
        }
        parts.attributes = map;
    }
    if (parts.content == ExtensionContent::TEXT) {
        std::string text_pointer = member_pointer(pointer, "text");
        parts.text = read_string(expect_member(parts.members, "text"), text_pointer, 1, 4096);
        expect_form(is_extension_value(parts.text), text_pointer, "a value of an extension");
    }
    return parts;
}

// The items of a list of extension elements: 1 to 32 elements.
static std::vector<yyjson_val *> read_extension_items(yyjson_val *value,
                                                      const std::string &pointer) {
    return read_array(value, pointer, 1, 32);
}

// The value of the member `elements` of an element whose tag is "elements".
static yyjson_val *child_elements(const ExtensionParts &parts) {
    return expect_member(parts.members, "elements");
}

static std::vector<ExtensionElement4> read_extensions_4(yyjson_val *value,
                                                        const std::string &pointer) {
    std::vector<ExtensionElement4> elements;
    std::vector<yyjson_val *> items = read_extension_items(value, pointer);
    for (size_t i = 0; i < items.size(); i++) {
        ExtensionParts parts = read_extension_parts(items[i], item_pointer(pointer, i), 0);
        switch (parts.content) {
        case ExtensionContent::EMPTY:
            elements.push_back(ExtensionLeafEmpty{.namespace_uri = parts.namespace_uri,
                                                  .name = parts.name,
                                                  .attributes = parts.attributes});
            break;
        case ExtensionContent::TEXT:
            elements.push_back(ExtensionLeafText{.namespace_uri = parts.namespace_uri,
                                                 .name = parts.name,
                                                 .attributes = parts.attributes,
                                                 .text = parts.text});
            break;
        case ExtensionContent::ELEMENTS:
            throw std::logic_error("an extension element of the level 4 has child elements");
        }
    }
    return elements;
}

static std::vector<ExtensionElement3> read_extensions_3(yyjson_val *value,
                                                        const std::string &pointer) {
    std::vector<ExtensionElement3> elements;
    std::vector<yyjson_val *> items = read_extension_items(value, pointer);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        ExtensionParts parts = read_extension_parts(items[i], item, 1);
        switch (parts.content) {
        case ExtensionEmpty::content:
            elements.push_back(ExtensionEmpty{.namespace_uri = parts.namespace_uri,
                                              .name = parts.name,
                                              .attributes = parts.attributes});
            break;
        case ExtensionText::content:
            elements.push_back(ExtensionText{.namespace_uri = parts.namespace_uri,
                                             .name = parts.name,
                                             .attributes = parts.attributes,
                                             .text = parts.text});
            break;
        case ExtensionElements3::content:
            elements.push_back(ExtensionElements3{
                .namespace_uri = parts.namespace_uri,
                .name = parts.name,
                .attributes = parts.attributes,
                .elements =
                    read_extensions_4(child_elements(parts), member_pointer(item, "elements")),
            });
            break;
        }
    }
    return elements;
}

static std::vector<ExtensionElement2> read_extensions_2(yyjson_val *value,
                                                        const std::string &pointer) {
    std::vector<ExtensionElement2> elements;
    std::vector<yyjson_val *> items = read_extension_items(value, pointer);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        ExtensionParts parts = read_extension_parts(items[i], item, 2);
        switch (parts.content) {
        case ExtensionEmpty::content:
            elements.push_back(ExtensionEmpty{.namespace_uri = parts.namespace_uri,
                                              .name = parts.name,
                                              .attributes = parts.attributes});
            break;
        case ExtensionText::content:
            elements.push_back(ExtensionText{.namespace_uri = parts.namespace_uri,
                                             .name = parts.name,
                                             .attributes = parts.attributes,
                                             .text = parts.text});
            break;
        case ExtensionElements2::content:
            elements.push_back(ExtensionElements2{
                .namespace_uri = parts.namespace_uri,
                .name = parts.name,
                .attributes = parts.attributes,
                .elements =
                    read_extensions_3(child_elements(parts), member_pointer(item, "elements")),
            });
            break;
        }
    }
    return elements;
}

// The list of the level 1: role_extensions or entity_extensions.
static std::vector<ExtensionElement1> read_extensions_1(yyjson_val *value,
                                                        const std::string &pointer) {
    std::vector<ExtensionElement1> elements;
    std::vector<yyjson_val *> items = read_extension_items(value, pointer);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        ExtensionParts parts = read_extension_parts(items[i], item, 3);
        switch (parts.content) {
        case ExtensionEmpty::content:
            elements.push_back(ExtensionEmpty{.namespace_uri = parts.namespace_uri,
                                              .name = parts.name,
                                              .attributes = parts.attributes});
            break;
        case ExtensionText::content:
            elements.push_back(ExtensionText{.namespace_uri = parts.namespace_uri,
                                             .name = parts.name,
                                             .attributes = parts.attributes,
                                             .text = parts.text});
            break;
        case ExtensionElements1::content:
            elements.push_back(ExtensionElements1{
                .namespace_uri = parts.namespace_uri,
                .name = parts.name,
                .attributes = parts.attributes,
                .elements =
                    read_extensions_2(child_elements(parts), member_pointer(item, "elements")),
            });
            break;
        }
    }
    return elements;
}

// ---- The descriptor ----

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

// Throws if the descriptor has the member eidas and conforms_to does not name eidas.
static void expect_eidas_named(const std::vector<profiles::Profile> &conforms_to) {
    for (profiles::Profile profile : conforms_to) {
        if (profile == profiles::Profile::EIDAS) {
            return;
        }
    }
    throw form_error("/eidas", "a descriptor with the eidas member names eidas in conforms_to");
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

// The members of the SAML descriptor that the two forms have, after the members of the
// role.
struct CommonTail {
    std::optional<std::vector<SingleLogoutService>> single_logout_services;
    std::optional<std::vector<std::string>> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<std::vector<ExtensionElement1>> role_extensions;
    std::optional<Organization> organization;
    std::optional<std::vector<Contact>> contacts;
    std::optional<Registration> registration;
    std::optional<std::vector<DescriptorAttribute>> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<std::vector<ExtensionElement1>> entity_extensions;
};

static CommonTail read_common_tail(const Members &members) {
    CommonTail tail;
    if (yyjson_val *member = find_member(members, "single_logout_services")) {
        tail.single_logout_services =
            read_single_logout_services(member, "/single_logout_services");
    }
    if (yyjson_val *member = find_member(members, "name_id_formats")) {
        std::vector<std::string> formats;
        std::vector<yyjson_val *> items = read_array(member, "/name_id_formats", 1, 16);
        for (size_t i = 0; i < items.size(); i++) {
            formats.push_back(read_uri(items[i], item_pointer("/name_id_formats", i), 2048));
        }
        expect_unique_texts(formats, "/name_id_formats");
        tail.name_id_formats = formats;
    }
    if (yyjson_val *member = find_member(members, "ui_info")) {
        tail.ui_info = read_ui_info(member, "/ui_info");
    }
    if (yyjson_val *member = find_member(members, "role_extensions")) {
        tail.role_extensions = read_extensions_1(member, "/role_extensions");
    }
    if (yyjson_val *member = find_member(members, "organization")) {
        tail.organization = read_organization(member, "/organization");
    }
    if (yyjson_val *member = find_member(members, "contacts")) {
        std::vector<Contact> contacts;
        std::vector<yyjson_val *> items = read_array(member, "/contacts", 1, 32);
        for (size_t i = 0; i < items.size(); i++) {
            contacts.push_back(read_contact(items[i], item_pointer("/contacts", i)));
        }
        tail.contacts = contacts;
    }
    if (yyjson_val *member = find_member(members, "registration")) {
        tail.registration = read_registration(member, "/registration");
    }
    if (yyjson_val *member = find_member(members, "entity_attributes")) {
        tail.entity_attributes = read_entity_attributes(member, "/entity_attributes");
    }
    if (yyjson_val *member = find_member(members, "algorithm_support")) {
        tail.algorithm_support = read_algorithm_support(member, "/algorithm_support");
    }
    if (yyjson_val *member = find_member(members, "entity_extensions")) {
        tail.entity_extensions = read_extensions_1(member, "/entity_extensions");
    }
    return tail;
}

// The members of a service provider before the common tail, with conforms_to, entity_id
// and keys.
static SpDescriptor read_sp_head(const Members &members,
                                 const std::vector<profiles::Profile> &conforms_to,
                                 const std::string &entity_id,
                                 const std::vector<DescriptorKey> &keys) {
    SpDescriptor sp = {
        .conforms_to = conforms_to,
        .entity_id = entity_id,
        .authn_requests_signed =
            read_bool(expect_member(members, "authn_requests_signed"), "/authn_requests_signed"),
        .want_assertions_signed =
            read_bool(expect_member(members, "want_assertions_signed"), "/want_assertions_signed"),
        .keys = keys,
        .assertion_consumer_services = read_assertion_consumer_services(
            expect_member(members, "assertion_consumer_services"), "/assertion_consumer_services"),
    };
    if (yyjson_val *member = find_member(members, "attribute_consuming_services")) {
        sp.attribute_consuming_services =
            read_attribute_consuming_services(member, "/attribute_consuming_services");
    }
    if (yyjson_val *member = find_member(members, "discovery_responses")) {
        sp.discovery_responses = read_discovery_responses(member, "/discovery_responses");
    }
    if (yyjson_val *member = find_member(members, "eidas")) {
        sp.eidas = read_sp_eidas(member, "/eidas");
        expect_eidas_named(conforms_to);
    }
    return sp;
}

// The members of an identity provider before the common tail, as for a service provider.
static IdpDescriptor read_idp_head(const Members &members,
                                   const std::vector<profiles::Profile> &conforms_to,
                                   const std::string &entity_id,
                                   const std::vector<DescriptorKey> &keys) {
    IdpDescriptor idp = {
        .conforms_to = conforms_to,
        .entity_id = entity_id,
        .want_authn_requests_signed = read_bool(
            expect_member(members, "want_authn_requests_signed"), "/want_authn_requests_signed"),
        .keys = keys,
        .single_sign_on_services = read_single_sign_on_services(
            expect_member(members, "single_sign_on_services"), "/single_sign_on_services"),
    };
    if (yyjson_val *member = find_member(members, "attributes")) {
        idp.attributes = read_attribute_declarations(member, "/attributes");
    }
    if (yyjson_val *member = find_member(members, "scopes")) {
        idp.scopes = read_scopes(member, "/scopes");
    }
    if (yyjson_val *member = find_member(members, "disco_hints")) {
        idp.disco_hints = read_disco_hints(member, "/disco_hints");
    }
    if (yyjson_val *member = find_member(members, "eidas")) {
        idp.eidas = read_idp_eidas(member, "/eidas");
        expect_eidas_named(conforms_to);
    }
    return idp;
}

static SpDescriptor with_tail(SpDescriptor sp, const CommonTail &tail) {
    sp.single_logout_services = tail.single_logout_services;
    sp.name_id_formats = tail.name_id_formats;
    sp.ui_info = tail.ui_info;
    sp.role_extensions = tail.role_extensions;
    sp.organization = tail.organization;
    sp.contacts = tail.contacts;
    sp.registration = tail.registration;
    sp.entity_attributes = tail.entity_attributes;
    sp.algorithm_support = tail.algorithm_support;
    sp.entity_extensions = tail.entity_extensions;
    return sp;
}

static IdpDescriptor with_tail(IdpDescriptor idp, const CommonTail &tail) {
    idp.single_logout_services = tail.single_logout_services;
    idp.name_id_formats = tail.name_id_formats;
    idp.ui_info = tail.ui_info;
    idp.role_extensions = tail.role_extensions;
    idp.organization = tail.organization;
    idp.contacts = tail.contacts;
    idp.registration = tail.registration;
    idp.entity_attributes = tail.entity_attributes;
    idp.algorithm_support = tail.algorithm_support;
    idp.entity_extensions = tail.entity_extensions;
    return idp;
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
    switch (role.value()) {
    case SpDescriptor::role:
        for (std::string_view name :
             {"authn_requests_signed", "want_assertions_signed", "assertion_consumer_services",
              "attribute_consuming_services", "discovery_responses"}) {
            permitted.push_back(name);
        }
        break;
    case IdpDescriptor::role:
        for (std::string_view name : {"want_authn_requests_signed", "single_sign_on_services",
                                      "attributes", "scopes", "disco_hints"}) {
            permitted.push_back(name);
        }
        break;
    }
    Members members = expect_object(root, "", permitted);

    std::vector<profiles::Profile> conforms_to =
        read_conforms_to(expect_member(members, "conforms_to"), "/conforms_to");
    std::string entity_id = read_entity_id(expect_member(members, "entity_id"));
    std::vector<DescriptorKey> keys = read_keys(expect_member(members, "keys"), "/keys");
    switch (role.value()) {
    case SpDescriptor::role: {
        SpDescriptor sp = read_sp_head(members, conforms_to, entity_id, keys);
        return SamlDescriptor{.form = with_tail(sp, read_common_tail(members))};
    }
    case IdpDescriptor::role: {
        IdpDescriptor idp = read_idp_head(members, conforms_to, entity_id, keys);
        return SamlDescriptor{.form = with_tail(idp, read_common_tail(members))};
    }
    }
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

Descriptor decode_descriptor(std::string_view text) {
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

static void put_word(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                     std::string_view word) {
    yyjson_mut_obj_add_strncpy(doc, object, name, word.data(), word.size());
}

static void append_text(yyjson_mut_doc *doc, yyjson_mut_val *array, std::string_view text) {
    yyjson_mut_arr_add_strncpy(doc, array, text.data(), text.size());
}

static yyjson_mut_val *encode_certificate(yyjson_mut_doc *doc,
                                          const DescriptorCertificate &certificate) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    switch (source_of(certificate)) {
    case CertificateFile::source: {
        const std::string &path = std::get<CertificateFile>(certificate).path;
        put_word(doc, object, "source", "file");
        yyjson_mut_obj_add_strncpy(doc, object, "path", path.data(), path.size());
        break;
    }
    case CertificateInline::source: {
        const std::string &text = std::get<CertificateInline>(certificate).der_base64;
        put_word(doc, object, "source", "inline");
        yyjson_mut_obj_add_strncpy(doc, object, "der_base64", text.data(), text.size());
        break;
    }
    }
    return object;
}

// The word of the use of a key.
static std::string_view use_word(const DescriptorKey &key) {
    switch (use_of(key)) {
    case SigningKey::use:
        return "signing";
    case EncryptionKey::use:
        return "encryption";
    case SigningAndEncryptionKey::use:
        return "signing_and_encryption";
    }
}

static yyjson_mut_val *encode_key(yyjson_mut_doc *doc, const DescriptorKey &key) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_word(doc, object, "use", use_word(key));
    yyjson_mut_obj_add_val(doc, object, "certificate",
                           encode_certificate(doc, key_certificate(key)));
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
    return object;
}

// The place of `keys` in the object of the descriptor: after `document`, `version`,
// `protocol`, `conforms_to`, `role`, `entity_id` and the flags of the role, as in the schema.
// Each form has a case that returns: the union rule of docs/code-style.md puts nothing after
// the switch.
static size_t keys_place(const SamlForm &form) {
    // cppcheck-suppress missingReturn
    switch (role_of(form)) {
    case SpDescriptor::role:
        // authn_requests_signed and want_assertions_signed.
        return 8;
    case IdpDescriptor::role:
        // want_authn_requests_signed.
        return 7;
    }
}

static std::string encode_saml_descriptor(const SamlDescriptor &descriptor) {
    JsonMutDoc document(yyjson_mut_doc_new(nullptr));
    yyjson_mut_doc *doc = document.get();
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    put_word(doc, root, "document", DOCUMENT_WORD);
    yyjson_mut_obj_add_int(doc, root, "version", DESCRIPTOR_VERSION);
    put_word(doc, root, "protocol", PROTOCOL_SAML);
    yyjson_mut_val *conforms_to = yyjson_mut_obj_add_arr(doc, root, "conforms_to");
    for (profiles::Profile profile : conforms_to_of(descriptor.form)) {
        append_text(doc, conforms_to, profiles::name(profile));
    }
    put_saml_descriptor_members(doc, root, descriptor);
    yyjson_mut_val *keys = yyjson_mut_arr(doc);
    for (const DescriptorKey &key : keys_of(descriptor.form)) {
        yyjson_mut_arr_append(keys, encode_key(doc, key));
    }
    yyjson_mut_obj_insert(root, yyjson_mut_str(doc, "keys"), keys, keys_place(descriptor.form));

    MallocText text(yyjson_mut_write(doc, YYJSON_WRITE_PRETTY_TWO_SPACES, nullptr));
    if (text == nullptr) {
        throw std::runtime_error("the JSON of the descriptor cannot be written");
    }
    return std::string(text.get()) + "\n";
}

std::string encode_descriptor(const Descriptor &descriptor) {
    switch (protocol_of(descriptor)) {
    case SamlDescriptor::protocol:
        return encode_saml_descriptor(std::get<SamlDescriptor>(descriptor));
    }
}

} // namespace json
