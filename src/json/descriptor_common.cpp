// The members of the JSON of the descriptor that the two roles have: the keys, mdui, the
// organization, the contacts, the registration, the algorithm support and the extension
// elements.
#include "descriptor_parts.hpp"

#include "../descriptor_forms.hpp"

namespace json {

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

std::vector<DescriptorKey> read_keys(yyjson_val *value, const std::string &pointer) {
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

CommonTail read_common_tail(const Members &members) {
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

} // namespace json
