// The values of the JSON of the descriptor: the checks of each JSON type and of each form
// of text, the localized texts, and the attributes.
#include "descriptor_parts.hpp"

#include <set>

#include "../descriptor_forms.hpp"

namespace json {

static const char CODE_FORM[] = "descriptor-JSON-02";

static const char NS_XML_SCHEMA[] = "http://www.w3.org/2001/XMLSchema";

// ---- Errors ----

DescriptorError form_error(const std::string &pointer, const std::string &message) {
    return DescriptorError{{.code = CODE_FORM, .pointer = pointer, .message = message}};
}

std::string member_pointer(const std::string &pointer, std::string_view name) {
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

std::string item_pointer(const std::string &pointer, size_t index) {
    return pointer + "/" + std::to_string(index);
}

// ---- Forms of texts that only the decoder checks ----

size_t character_count(std::string_view text) {
    size_t count = 0;
    for (char character : text) {
        uint8_t byte = static_cast<uint8_t>(character);
        if ((byte & 0xC0) != 0x80) {
            count = count + 1;
        }
    }
    return count;
}

// ---- Reading values ----

Members expect_object(yyjson_val *value, const std::string &pointer,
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

yyjson_val *find_member(const Members &members, const char *name) {
    return yyjson_obj_get(members.object, name);
}

yyjson_val *expect_member(const Members &members, const char *name) {
    yyjson_val *value = yyjson_obj_get(members.object, name);
    if (value == nullptr) {
        throw form_error(members.pointer, std::string("the member ") + name + " is necessary");
    }
    return value;
}

bool read_bool(yyjson_val *value, const std::string &pointer) {
    if (!yyjson_is_bool(value)) {
        throw form_error(pointer, "the value is not true or false");
    }
    return yyjson_get_bool(value);
}

int64_t read_integer(yyjson_val *value, const std::string &pointer, int64_t minimum,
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

void expect_xml_text(std::string_view text, const std::string &pointer, size_t maximum) {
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

std::string read_string(yyjson_val *value, const std::string &pointer, size_t minimum,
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

void expect_form(bool correct, const std::string &pointer, const std::string &form) {
    if (!correct) {
        throw form_error(pointer, "the text does not have the form of " + form);
    }
}

std::string read_text(yyjson_val *value, const std::string &pointer, size_t maximum) {
    std::string text = read_string(value, pointer, 1, maximum);
    expect_form(is_text(text), pointer, "a text with no white space at its ends");
    return text;
}

std::string read_uri(yyjson_val *value, const std::string &pointer, size_t maximum) {
    std::string text = read_string(value, pointer, 1, maximum);
    expect_form(is_uri(text), pointer, "an absolute URI");
    return text;
}

std::string read_http_url(yyjson_val *value, const std::string &pointer) {
    std::string text = read_string(value, pointer, 1, 2048);
    expect_form(is_http_url(text), pointer, "an http or https URL");
    return text;
}

std::string read_lang(yyjson_val *value, const std::string &pointer) {
    std::string text = read_string(value, pointer, 1, 64);
    expect_form(is_lang(text), pointer, "a language tag");
    return text;
}

std::vector<yyjson_val *> read_array(yyjson_val *value, const std::string &pointer, size_t minimum,
                                     size_t maximum) {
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

void expect_unique_texts(const std::vector<std::string> &texts, const std::string &pointer) {
    std::set<std::string> seen(texts.begin(), texts.end());
    if (seen.size() != texts.size()) {
        throw form_error(pointer, "the list has two equal items");
    }
}

// ---- The shapes of the descriptor ----

static LocalizedText read_localized_text(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"lang", "text"});
    return {
        .lang = read_lang(expect_member(members, "lang"), member_pointer(pointer, "lang")),
        .text = read_text(expect_member(members, "text"), member_pointer(pointer, "text"), 2048),
    };
}

std::vector<LocalizedText> read_localized_texts(yyjson_val *value, const std::string &pointer) {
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

std::vector<LocalizedUrl> read_localized_urls(yyjson_val *value, const std::string &pointer) {
    std::vector<LocalizedUrl> urls;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 32);
    for (size_t i = 0; i < items.size(); i++) {
        urls.push_back(read_localized_url(items[i], item_pointer(pointer, i)));
    }
    return urls;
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

std::vector<DescriptorAttribute> read_entity_attributes(yyjson_val *value,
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

std::vector<AttributeDeclaration> read_attribute_declarations(yyjson_val *value,
                                                              const std::string &pointer) {
    std::vector<AttributeDeclaration> attributes;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        attributes.push_back(read_attribute_declaration(items[i], item_pointer(pointer, i)));
    }
    return attributes;
}

RequestedAttribute read_requested_attribute(yyjson_val *value, const std::string &pointer) {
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

} // namespace json
