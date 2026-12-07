#include "descriptor_checks.hpp"

#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "../descriptor_forms.hpp"
#include "../limits.hpp"

namespace json {

static const char CODE_FORM[] = "descriptor-JSON-02";
static const char CODE_ENTITY_ID_BYTES[] = "descriptor-ID-01";
static const char CODE_TEXT_BYTES[] = "descriptor-TEXT-01";
static const char CODE_XML_TEXT[] = "descriptor-TEXT-02";

// ---- Problems ----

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

// ---- The forms of the values ----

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

// descriptor-TEXT-01: a text is not more bytes than its maximum in characters; the schema
// counts characters and the process counts bytes. descriptor-TEXT-02: no text has U+FFFE or
// U+FFFF, which XML 1.0 cannot have.
static void expect_xml_text(std::string_view text, const std::string &pointer, size_t maximum) {
    if (text.size() > maximum) {
        throw DescriptorError{{.code = CODE_TEXT_BYTES,
                               .pointer = pointer,
                               .message = "the text is more bytes than its maximum"}};
    }
    if (text.find("\xEF\xBF\xBE") != std::string_view::npos ||
        text.find("\xEF\xBF\xBF") != std::string_view::npos) {
        throw DescriptorError{{.code = CODE_XML_TEXT,
                               .pointer = pointer,
                               .message = "the text has U+FFFE or U+FFFF"}};
    }
}

// Throws if the text is not `minimum` to `maximum` characters.
static void expect_text_length(std::string_view text, const std::string &pointer, size_t minimum,
                               size_t maximum) {
    size_t count = character_count(text);
    if (count < minimum || count > maximum) {
        throw form_error(pointer, "the length of the text is not permitted");
    }
    expect_xml_text(text, pointer, maximum);
}

// Throws the form error "the text does not have the form of <form>" if `correct` is false.
static void expect_form(bool correct, const std::string &pointer, const std::string &form) {
    if (!correct) {
        throw form_error(pointer, "the text does not have the form of " + form);
    }
}

// The definition `text` of 1 to `maximum` characters.
static void check_text(const std::string &text, const std::string &pointer, size_t maximum) {
    expect_text_length(text, pointer, 1, maximum);
    expect_form(is_text(text), pointer, "a text with no white space at its ends");
}

// The text of an attribute value: 0 to `maximum` characters, with no white space at its ends.
static void check_value_text(const std::string &text, const std::string &pointer, size_t maximum) {
    expect_text_length(text, pointer, 0, maximum);
    expect_form(is_text(text), pointer, "a text with no white space at its ends");
}

static void check_uri(const std::string &text, const std::string &pointer, size_t maximum) {
    expect_text_length(text, pointer, 1, maximum);
    expect_form(is_uri(text), pointer, "an absolute URI");
}

static void check_http_url(const std::string &text, const std::string &pointer) {
    expect_text_length(text, pointer, 1, 2048);
    expect_form(is_http_url(text), pointer, "an http or https URL");
}

static void check_lang(const std::string &text, const std::string &pointer) {
    expect_text_length(text, pointer, 1, 64);
    expect_form(is_lang(text), pointer, "a language tag");
}

static void check_node_country(const std::string &text, const std::string &pointer) {
    expect_text_length(text, pointer, 1, 2);
    bool correct =
        text.size() == 2 && text[0] >= 'A' && text[0] <= 'Z' && text[1] >= 'A' && text[1] <= 'Z';
    expect_form(correct, pointer, "an ISO 3166-1 alpha-2 code");
}

// A list of `minimum` to `maximum` items. A list of the model is a member of the document
// only when it has an item: the schema needs one item at least.
static void expect_count(size_t count, size_t minimum, size_t maximum, const std::string &pointer) {
    if (count < minimum || count > maximum) {
        throw form_error(pointer, "the number of items is not permitted");
    }
}

// Throws if two items of a list are equal (uniqueItems).
static void expect_unique_texts(const std::vector<std::string> &texts, const std::string &pointer) {
    std::set<std::string> seen(texts.begin(), texts.end());
    if (seen.size() != texts.size()) {
        throw form_error(pointer, "the list has two equal items");
    }
}

// `is_der_base64`: the base64 text of DER bytes, with no white space. Groups of four
// characters, the last group with "=" or "==" at its end or with none, and one group at
// least that has no "=".
static bool is_base64_character(char character) {
    return (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
           (character >= '0' && character <= '9') || character == '+' || character == '/';
}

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

// ---- The parts of the model ----

// The JSON layer checks the form of `lang` and `text`, and the number of texts
// (descriptor_reflect.hpp). The bytes of a text stay a rule of the process.
static void check_localized_texts(const LocalizedTexts &values, const std::string &pointer) {
    for (size_t i = 0; i < values.items.size(); i++) {
        expect_xml_text(values.items[i].text.text, member_pointer(item_pointer(pointer, i), "text"),
                        2048);
    }
}

// The JSON layer checks the form of `lang` and `url` (descriptor_reflect.hpp).
static void check_localized_url(const LocalizedUrl &value, const std::string &pointer) {
    expect_xml_text(value.url.text, member_pointer(pointer, "url"), 2048);
}

static void check_localized_urls(const std::vector<LocalizedUrl> &values,
                                 const std::string &pointer) {
    expect_count(values.size(), 1, 32, pointer);
    for (size_t i = 0; i < values.size(); i++) {
        check_localized_url(values[i], item_pointer(pointer, i));
    }
}

static void check_organization(const Organization &value, const std::string &pointer) {
    check_localized_texts(value.names, member_pointer(pointer, "names"));
    check_localized_texts(value.display_names, member_pointer(pointer, "display_names"));
    check_localized_urls(value.urls, member_pointer(pointer, "urls"));
}

// The email_addresses of a contact: `mailto:` and a token.
static void check_email_address(const std::string &text, const std::string &pointer) {
    expect_text_length(text, pointer, 1, 1024);
    expect_form(is_mailto(text), pointer, "a mailto: URI");
}

static void check_contact(const Contact &value, const std::string &pointer) {
    if (value.company.has_value()) {
        check_text(value.company.value(), member_pointer(pointer, "company"), 2048);
    }
    if (value.given_name.has_value()) {
        check_text(value.given_name.value(), member_pointer(pointer, "given_name"), 2048);
    }
    if (value.sur_name.has_value()) {
        check_text(value.sur_name.value(), member_pointer(pointer, "sur_name"), 2048);
    }
    if (value.email_addresses.has_value()) {
        const std::vector<std::string> &addresses = value.email_addresses.value();
        std::string list_pointer = member_pointer(pointer, "email_addresses");
        expect_count(addresses.size(), 1, 8, list_pointer);
        for (size_t i = 0; i < addresses.size(); i++) {
            check_email_address(addresses[i], item_pointer(list_pointer, i));
        }
        expect_unique_texts(addresses, list_pointer);
    }
    if (value.telephone_numbers.has_value()) {
        const std::vector<std::string> &numbers = value.telephone_numbers.value();
        std::string list_pointer = member_pointer(pointer, "telephone_numbers");
        expect_count(numbers.size(), 1, 8, list_pointer);
        for (size_t i = 0; i < numbers.size(); i++) {
            check_text(numbers[i], item_pointer(list_pointer, i), 2048);
        }
        expect_unique_texts(numbers, list_pointer);
    }
}

static void check_attribute_value(const DescriptorAttributeValue &value,
                                  const std::string &pointer) {
    switch (type_of(value)) {
    case TextValue::type:
        check_value_text(std::get<TextValue>(value).text, member_pointer(pointer, "text"), 4096);
        break;
    case TypedTextValue::type:
        check_value_text(std::get<TypedTextValue>(value).text, member_pointer(pointer, "text"),
                         4096);
        break;
    }
}

static void check_attribute_values(const std::vector<DescriptorAttributeValue> &values,
                                   const std::string &pointer) {
    expect_count(values.size(), 1, 64, pointer);
    for (size_t i = 0; i < values.size(); i++) {
        check_attribute_value(values[i], item_pointer(pointer, i));
    }
}

// The members `name`, `name_format` and `friendly_name` of a saml:Attribute.
static void check_attribute_names(const std::string &name, const std::optional<std::string> &format,
                                  const std::optional<std::string> &friendly_name,
                                  const std::string &pointer) {
    check_text(name, member_pointer(pointer, "name"), 2048);
    if (format.has_value()) {
        check_uri(format.value(), member_pointer(pointer, "name_format"), 2048);
    }
    if (friendly_name.has_value()) {
        check_text(friendly_name.value(), member_pointer(pointer, "friendly_name"), 2048);
    }
}

static void check_attribute(const DescriptorAttribute &value, const std::string &pointer) {
    check_attribute_names(value.name, value.name_format, value.friendly_name, pointer);
    check_attribute_values(value.values, member_pointer(pointer, "values"));
}

static void check_attribute_declaration(const AttributeDeclaration &value,
                                        const std::string &pointer) {
    check_attribute_names(value.name, value.name_format, value.friendly_name, pointer);
    if (value.values.has_value()) {
        check_attribute_values(value.values.value(), member_pointer(pointer, "values"));
    }
}

static void check_requested_attribute(const RequestedAttribute &value, const std::string &pointer) {
    check_text(value.name, member_pointer(pointer, "name"), 2048);
    if (value.name_format.has_value()) {
        check_uri(value.name_format.value(), member_pointer(pointer, "name_format"), 2048);
    }
    if (value.friendly_name.has_value()) {
        check_text(value.friendly_name.value(), member_pointer(pointer, "friendly_name"), 2048);
    }
    if (value.values.has_value()) {
        check_attribute_values(value.values.value(), member_pointer(pointer, "values"));
    }
}

// The definition `index`: an integer from 0 to 65535.
static void check_index(int64_t index, const std::string &pointer) {
    if (index < 0 || index > 65535) {
        throw form_error(pointer, "the number is out of range");
    }
}

static void check_attribute_consuming_service(const AttributeConsumingService &value,
                                              const std::string &pointer) {
    check_index(value.index, member_pointer(pointer, "index"));
    check_localized_texts(value.names, member_pointer(pointer, "names"));
    if (value.descriptions.has_value()) {
        check_localized_texts(value.descriptions.value(), member_pointer(pointer, "descriptions"));
    }
    const std::vector<RequestedAttribute> &attributes = value.requested_attributes;
    std::string list_pointer = member_pointer(pointer, "requested_attributes");
    expect_count(attributes.size(), 1, 64, list_pointer);
    for (size_t i = 0; i < attributes.size(); i++) {
        check_requested_attribute(attributes[i], item_pointer(list_pointer, i));
    }
}

static void check_attribute_consuming_services(const AttributeConsumingServices &value,
                                               const std::string &pointer) {
    check_index(value.default_index, member_pointer(pointer, "default_index"));
    std::string list_pointer = member_pointer(pointer, "services");
    expect_count(value.services.size(), 1, 64, list_pointer);
    for (size_t i = 0; i < value.services.size(); i++) {
        check_attribute_consuming_service(value.services[i], item_pointer(list_pointer, i));
    }
}

// The JSON layer checks the range of `index` and the form of `location`
// (descriptor_reflect.hpp).
static void check_assertion_consumer_service(const AssertionConsumerService &value,
                                             const std::string &pointer) {
    expect_xml_text(value.location.text, member_pointer(pointer, "location"), 2048);
}

static void check_assertion_consumer_services(const AssertionConsumerServices &value,
                                              const std::string &pointer) {
    check_index(value.default_index, member_pointer(pointer, "default_index"));
    std::string list_pointer = member_pointer(pointer, "endpoints");
    expect_count(value.endpoints.size(), 1, 64, list_pointer);
    for (size_t i = 0; i < value.endpoints.size(); i++) {
        check_assertion_consumer_service(value.endpoints[i], item_pointer(list_pointer, i));
    }
}

static void check_single_sign_on_service(const SingleSignOnService &value,
                                         const std::string &pointer) {
    check_http_url(value.location, member_pointer(pointer, "location"));
}

static void check_single_logout_service(const SingleLogoutService &value,
                                        const std::string &pointer) {
    check_http_url(value.location, member_pointer(pointer, "location"));
    if (value.response_location.has_value()) {
        check_http_url(value.response_location.value(),
                       member_pointer(pointer, "response_location"));
    }
}

static void check_discovery_response(const DiscoveryResponse &value, const std::string &pointer) {
    check_index(value.index, member_pointer(pointer, "index"));
    check_http_url(value.location, member_pointer(pointer, "location"));
}

static void check_discovery_responses(const DiscoveryResponses &value, const std::string &pointer) {
    check_index(value.default_index, member_pointer(pointer, "default_index"));
    std::string list_pointer = member_pointer(pointer, "endpoints");
    expect_count(value.endpoints.size(), 1, 64, list_pointer);
    for (size_t i = 0; i < value.endpoints.size(); i++) {
        check_discovery_response(value.endpoints[i], item_pointer(list_pointer, i));
    }
}

// ---- Keys ----

static void check_certificate(const DescriptorCertificate &value, const std::string &pointer) {
    switch (source_of(value)) {
    case CertificateFile::source: {
        std::string text_pointer = member_pointer(pointer, "path");
        const std::string &path = std::get<CertificateFile>(value).path;
        expect_text_length(path, text_pointer, 1, 4096);
        expect_form(is_text(path), text_pointer, "a path with no white space at its ends");
        break;
    }
    case CertificateInline::source: {
        std::string text_pointer = member_pointer(pointer, "der_base64");
        const std::string &text = std::get<CertificateInline>(value).der_base64;
        expect_text_length(text, text_pointer, 1, 16384);
        expect_form(is_der_base64(text), text_pointer, "base64 text with no white space");
        break;
    }
    }
}

static void check_encryption_methods(const std::optional<std::vector<EncryptionMethod>> &methods,
                                     const std::string &pointer) {
    if (!methods.has_value()) {
        return;
    }
    const std::vector<EncryptionMethod> &list = methods.value();
    expect_count(list.size(), 1, 8, pointer);
    std::set<EncryptionMethod> seen(list.begin(), list.end());
    if (seen.size() != list.size()) {
        throw form_error(pointer, "the list has two equal items");
    }
}

static void
check_key_transport_methods(const std::optional<std::vector<KeyTransportAlgorithm>> &methods,
                            const std::string &pointer) {
    if (!methods.has_value()) {
        return;
    }
    const std::vector<KeyTransportAlgorithm> &list = methods.value();
    expect_count(list.size(), 1, 8, pointer);
    std::set<KeyTransportAlgorithm> seen(list.begin(), list.end());
    if (seen.size() != list.size()) {
        throw form_error(pointer, "the list has two equal items");
    }
    for (KeyTransportAlgorithm method : list) {
        // The descriptor names the key transports of RSA; ECDH-ES is not one of them.
        if (method == KeyTransportAlgorithm::ECDH_ES) {
            throw form_error(pointer, "the algorithm is not rsa-oaep-mgf1p or rsa-oaep-sha256");
        }
    }
}

static void check_key(const DescriptorKey &value, const std::string &pointer) {
    switch (use_of(value)) {
    case SigningKey::use:
        check_certificate(std::get<SigningKey>(value).certificate,
                          member_pointer(pointer, "certificate"));
        break;
    case EncryptionKey::use: {
        const EncryptionKey &key = std::get<EncryptionKey>(value);
        check_certificate(key.certificate, member_pointer(pointer, "certificate"));
        check_encryption_methods(key.content_encryption_methods,
                                 member_pointer(pointer, "content_encryption_methods"));
        check_key_transport_methods(key.key_transport_methods,
                                    member_pointer(pointer, "key_transport_methods"));
        break;
    }
    case SigningAndEncryptionKey::use: {
        const SigningAndEncryptionKey &key = std::get<SigningAndEncryptionKey>(value);
        check_certificate(key.certificate, member_pointer(pointer, "certificate"));
        check_encryption_methods(key.content_encryption_methods,
                                 member_pointer(pointer, "content_encryption_methods"));
        check_key_transport_methods(key.key_transport_methods,
                                    member_pointer(pointer, "key_transport_methods"));
        break;
    }
    }
}

// The keys of a role: one of them signs at least. The JSON layer checks that there are 1 to 8
// (descriptor_reflect.hpp).
static void check_keys(const std::vector<DescriptorKey> &keys, const std::string &pointer) {
    bool one_signs = false;
    for (size_t i = 0; i < keys.size(); i++) {
        check_key(keys[i], item_pointer(pointer, i));
        one_signs = one_signs || key_signs(keys[i]);
    }
    if (!one_signs) {
        throw form_error(pointer, "no key can sign: one key at least has the use signing or "
                                  "signing_and_encryption");
    }
}

// ---- The information for a user interface and for discovery ----

static void check_keywords(const Keywords &value, const std::string &pointer) {
    check_lang(value.lang, member_pointer(pointer, "lang"));
    std::string list_pointer = member_pointer(pointer, "words");
    expect_count(value.words.size(), 1, 64, list_pointer);
    for (size_t i = 0; i < value.words.size(); i++) {
        std::string item = item_pointer(list_pointer, i);
        expect_text_length(value.words[i], item, 1, 256);
        expect_form(is_keyword(value.words[i]), item, "a keyword");
    }
    expect_unique_texts(value.words, list_pointer);
}

static void check_logo(const Logo &value, const std::string &pointer) {
    std::string url_pointer = member_pointer(pointer, "url");
    expect_text_length(value.url, url_pointer, 1, 65536);
    expect_form(is_logo_url(value.url), url_pointer,
                "an http or https URL, or a data URL of an image");
    if (value.width_pixels < 1 || value.width_pixels > 100000) {
        throw form_error(member_pointer(pointer, "width_pixels"), "the number is out of range");
    }
    if (value.height_pixels < 1 || value.height_pixels > 100000) {
        throw form_error(member_pointer(pointer, "height_pixels"), "the number is out of range");
    }
    if (value.lang.has_value()) {
        check_lang(value.lang.value(), member_pointer(pointer, "lang"));
    }
}

static void check_ui_info(const UiInfo &value, const std::string &pointer) {
    size_t members = 0;
    if (value.display_names.has_value()) {
        check_localized_texts(value.display_names.value(),
                              member_pointer(pointer, "display_names"));
        members = members + 1;
    }
    if (value.descriptions.has_value()) {
        check_localized_texts(value.descriptions.value(), member_pointer(pointer, "descriptions"));
        members = members + 1;
    }
    if (value.keywords.has_value()) {
        std::string list_pointer = member_pointer(pointer, "keywords");
        expect_count(value.keywords.value().size(), 1, 32, list_pointer);
        for (size_t i = 0; i < value.keywords.value().size(); i++) {
            check_keywords(value.keywords.value()[i], item_pointer(list_pointer, i));
        }
        members = members + 1;
    }
    if (value.information_urls.has_value()) {
        check_localized_urls(value.information_urls.value(),
                             member_pointer(pointer, "information_urls"));
        members = members + 1;
    }
    if (value.privacy_statement_urls.has_value()) {
        check_localized_urls(value.privacy_statement_urls.value(),
                             member_pointer(pointer, "privacy_statement_urls"));
        members = members + 1;
    }
    if (value.logos.has_value()) {
        std::string list_pointer = member_pointer(pointer, "logos");
        expect_count(value.logos.value().size(), 1, 16, list_pointer);
        for (size_t i = 0; i < value.logos.value().size(); i++) {
            check_logo(value.logos.value()[i], item_pointer(list_pointer, i));
        }
        members = members + 1;
    }
    if (members == 0) {
        throw form_error(pointer, "the object has no member");
    }
}

// The form of a hint: a text with no white space, or an absolute URI.
enum class HintForm : std::uint8_t {
    TOKEN,
    URI,
};

static void check_hints(const std::optional<std::vector<std::string>> &hints,
                        const std::string &pointer, size_t maximum_length, HintForm form) {
    if (!hints.has_value()) {
        return;
    }
    const std::vector<std::string> &list = hints.value();
    expect_count(list.size(), 1, 64, pointer);
    for (size_t i = 0; i < list.size(); i++) {
        std::string item = item_pointer(pointer, i);
        expect_text_length(list[i], item, 1, maximum_length);
        switch (form) {
        case HintForm::TOKEN:
            expect_form(is_token(list[i]), item, "a text with no white space");
            break;
        case HintForm::URI:
            expect_form(is_uri(list[i]), item, "an absolute URI");
            break;
        }
    }
    expect_unique_texts(list, pointer);
}

static void check_disco_hints(const DiscoHints &value, const std::string &pointer) {
    size_t members = 0;
    if (value.ip_hints.has_value()) {
        check_hints(value.ip_hints, member_pointer(pointer, "ip_hints"), 64, HintForm::TOKEN);
        members = members + 1;
    }
    if (value.domain_hints.has_value()) {
        check_hints(value.domain_hints, member_pointer(pointer, "domain_hints"), 255,
                    HintForm::TOKEN);
        members = members + 1;
    }
    if (value.geolocation_hints.has_value()) {
        check_hints(value.geolocation_hints, member_pointer(pointer, "geolocation_hints"), 255,
                    HintForm::URI);
        members = members + 1;
    }
    if (members == 0) {
        throw form_error(pointer, "the object has no member");
    }
}

// ---- Scopes ----

static void check_scope(const Scope &value, const std::string &pointer) {
    switch (match_of(value)) {
    case LiteralScope::match: {
        std::string text_pointer = member_pointer(pointer, "value");
        const std::string &text = std::get<LiteralScope>(value).value;
        expect_text_length(text, text_pointer, 1, 255);
        expect_form(is_token(text), text_pointer, "a text with no white space");
        break;
    }
    case RegexpScope::match: {
        std::string text_pointer = member_pointer(pointer, "pattern");
        const std::string &text = std::get<RegexpScope>(value).pattern;
        expect_text_length(text, text_pointer, 1, 1024);
        expect_form(is_token(text), text_pointer, "a text with no white space");
        break;
    }
    }
}

static void check_scopes(const std::vector<Scope> &scopes, const std::string &pointer) {
    expect_count(scopes.size(), 1, 64, pointer);
    for (size_t i = 0; i < scopes.size(); i++) {
        check_scope(scopes[i], item_pointer(pointer, i));
        for (size_t other = 0; other < i; other++) {
            if (scopes[other] == scopes[i]) {
                throw form_error(pointer, "the list has two equal items");
            }
        }
    }
}

// ---- eIDAS, algorithms, registration ----

static void check_sp_eidas(const SpEidas &value, const std::string &pointer) {
    size_t members = 0;
    if (value.node_country.has_value()) {
        check_node_country(value.node_country.value(), member_pointer(pointer, "node_country"));
        members = members + 1;
    }
    if (value.sp_type.has_value()) {
        members = members + 1;
    }
    if (members == 0) {
        throw form_error(pointer, "the object has no member");
    }
}

static void check_idp_eidas(const IdpEidas &value, const std::string &pointer) {
    check_node_country(value.node_country, member_pointer(pointer, "node_country"));
}

static void check_signing_methods(const std::vector<SigningMethodSupport> &methods,
                                  const std::string &pointer) {
    expect_count(methods.size(), 1, 16, pointer);
    for (size_t i = 0; i < methods.size(); i++) {
        std::string item = item_pointer(pointer, i);
        const SigningMethodSupport &method = methods[i];
        if (method.min_key_bits.has_value()) {
            int64_t bits = method.min_key_bits.value();
            if (bits < 256 || bits > 16384) {
                throw form_error(member_pointer(item, "min_key_bits"),
                                 "the number is out of range");
            }
        }
        if (method.max_key_bits.has_value()) {
            int64_t bits = method.max_key_bits.value();
            if (bits < 256 || bits > 16384) {
                throw form_error(member_pointer(item, "max_key_bits"),
                                 "the number is out of range");
            }
        }
    }
}

static void check_algorithm_support(const AlgorithmSupport &value, const std::string &pointer) {
    size_t members = 0;
    if (value.digest_methods.has_value()) {
        std::string list_pointer = member_pointer(pointer, "digest_methods");
        const std::vector<DigestMethod> &list = value.digest_methods.value();
        expect_count(list.size(), 1, 8, list_pointer);
        std::set<DigestMethod> seen(list.begin(), list.end());
        if (seen.size() != list.size()) {
            throw form_error(list_pointer, "the list has two equal items");
        }
        members = members + 1;
    }
    if (value.signing_methods.has_value()) {
        check_signing_methods(value.signing_methods.value(),
                              member_pointer(pointer, "signing_methods"));
        members = members + 1;
    }
    if (members == 0) {
        throw form_error(pointer, "the object has no member");
    }
}

static void check_registration(const Registration &value, const std::string &pointer) {
    check_uri(value.authority, member_pointer(pointer, "authority"), 2048);
    if (value.instant.has_value()) {
        std::string instant_pointer = member_pointer(pointer, "instant");
        expect_text_length(value.instant.value(), instant_pointer, 1, 20);
        expect_form(is_utc_time(value.instant.value()), instant_pointer, "a UTC time");
    }
    if (value.policies.has_value()) {
        check_localized_urls(value.policies.value(), member_pointer(pointer, "policies"));
    }
}

// ---- Extension elements: one function for each of the four levels ----

// The members that each level has: the namespace, the name and the attributes.
static void check_extension_head(std::string_view namespace_uri, const std::string &name,
                                 const std::optional<ExtensionAttributes> &attributes,
                                 const std::string &pointer) {
    std::string namespace_pointer = member_pointer(pointer, "namespace");
    expect_text_length(namespace_uri, namespace_pointer, 1, 2048);
    expect_form(is_uri(namespace_uri), namespace_pointer, "an absolute URI");
    if (is_reserved_namespace(namespace_uri)) {
        throw form_error(namespace_pointer, "the namespace is reserved");
    }
    std::string name_pointer = member_pointer(pointer, "name");
    expect_text_length(name, name_pointer, 1, 256);
    expect_form(is_extension_name(name), name_pointer, "an XML name with no prefix");
    if (!attributes.has_value()) {
        return;
    }
    std::string attributes_pointer = member_pointer(pointer, "attributes");
    const ExtensionAttributes &map = attributes.value();
    expect_count(map.size(), 1, 16, attributes_pointer);
    for (const std::pair<const std::string, std::string> &attribute : map) {
        std::string attribute_pointer = member_pointer(attributes_pointer, attribute.first);
        bool correct_name = character_count(attribute.first) <= 2400 &&
                            is_extension_attribute_name(attribute.first);
        if (!correct_name) {
            throw form_error(attribute_pointer, "the attribute name is not permitted");
        }
        expect_xml_text(attribute.first, attribute_pointer, 2400);
        expect_text_length(attribute.second, attribute_pointer, 0, 4096);
        expect_form(is_extension_value(attribute.second), attribute_pointer,
                    "a value of an extension");
    }
}

static void check_extension_text(const std::string &text, const std::string &pointer) {
    std::string text_pointer = member_pointer(pointer, "text");
    expect_text_length(text, text_pointer, 1, 4096);
    expect_form(is_extension_value(text), text_pointer, "a value of an extension");
}

static void check_extension_1(const ExtensionElement1 &element, const std::string &pointer);
static void check_extension_2(const ExtensionElement2 &element, const std::string &pointer);
static void check_extension_3(const ExtensionElement3 &element, const std::string &pointer);
static void check_extension_4(const ExtensionElement4 &element, const std::string &pointer);

static void check_extensions_1(const std::vector<ExtensionElement1> &elements,
                               const std::string &pointer) {
    expect_count(elements.size(), 1, 32, pointer);
    for (size_t i = 0; i < elements.size(); i++) {
        check_extension_1(elements[i], item_pointer(pointer, i));
    }
}

static void check_extensions_2(const std::vector<ExtensionElement2> &elements,
                               const std::string &pointer) {
    expect_count(elements.size(), 1, 32, pointer);
    for (size_t i = 0; i < elements.size(); i++) {
        check_extension_2(elements[i], item_pointer(pointer, i));
    }
}

static void check_extensions_3(const std::vector<ExtensionElement3> &elements,
                               const std::string &pointer) {
    expect_count(elements.size(), 1, 32, pointer);
    for (size_t i = 0; i < elements.size(); i++) {
        check_extension_3(elements[i], item_pointer(pointer, i));
    }
}

static void check_extensions_4(const std::vector<ExtensionElement4> &elements,
                               const std::string &pointer) {
    expect_count(elements.size(), 1, 32, pointer);
    for (size_t i = 0; i < elements.size(); i++) {
        check_extension_4(elements[i], item_pointer(pointer, i));
    }
}

static void check_extension_1(const ExtensionElement1 &element, const std::string &pointer) {
    switch (content_of_1(element)) {
    case ExtensionEmpty::content: {
        const ExtensionEmpty &empty = std::get<ExtensionEmpty>(element);
        check_extension_head(empty.namespace_uri, empty.name, empty.attributes, pointer);
        break;
    }
    case ExtensionText::content: {
        const ExtensionText &text = std::get<ExtensionText>(element);
        check_extension_head(text.namespace_uri, text.name, text.attributes, pointer);
        check_extension_text(text.text, pointer);
        break;
    }
    case ExtensionElements1::content: {
        const ExtensionElements1 &children = std::get<ExtensionElements1>(element);
        check_extension_head(children.namespace_uri, children.name, children.attributes, pointer);
        check_extensions_2(children.elements, member_pointer(pointer, "elements"));
        break;
    }
    }
}

static void check_extension_2(const ExtensionElement2 &element, const std::string &pointer) {
    switch (content_of_2(element)) {
    case ExtensionEmpty::content: {
        const ExtensionEmpty &empty = std::get<ExtensionEmpty>(element);
        check_extension_head(empty.namespace_uri, empty.name, empty.attributes, pointer);
        break;
    }
    case ExtensionText::content: {
        const ExtensionText &text = std::get<ExtensionText>(element);
        check_extension_head(text.namespace_uri, text.name, text.attributes, pointer);
        check_extension_text(text.text, pointer);
        break;
    }
    case ExtensionElements2::content: {
        const ExtensionElements2 &children = std::get<ExtensionElements2>(element);
        check_extension_head(children.namespace_uri, children.name, children.attributes, pointer);
        check_extensions_3(children.elements, member_pointer(pointer, "elements"));
        break;
    }
    }
}

static void check_extension_3(const ExtensionElement3 &element, const std::string &pointer) {
    switch (content_of_3(element)) {
    case ExtensionEmpty::content: {
        const ExtensionEmpty &empty = std::get<ExtensionEmpty>(element);
        check_extension_head(empty.namespace_uri, empty.name, empty.attributes, pointer);
        break;
    }
    case ExtensionText::content: {
        const ExtensionText &text = std::get<ExtensionText>(element);
        check_extension_head(text.namespace_uri, text.name, text.attributes, pointer);
        check_extension_text(text.text, pointer);
        break;
    }
    case ExtensionElements3::content: {
        const ExtensionElements3 &children = std::get<ExtensionElements3>(element);
        check_extension_head(children.namespace_uri, children.name, children.attributes, pointer);
        check_extensions_4(children.elements, member_pointer(pointer, "elements"));
        break;
    }
    }
}

static void check_extension_4(const ExtensionElement4 &element, const std::string &pointer) {
    switch (content_of_4(element)) {
    case ExtensionLeafEmpty::content: {
        const ExtensionLeafEmpty &empty = std::get<ExtensionLeafEmpty>(element);
        check_extension_head(empty.namespace_uri, empty.name, empty.attributes, pointer);
        break;
    }
    case ExtensionLeafText::content: {
        const ExtensionLeafText &text = std::get<ExtensionLeafText>(element);
        check_extension_head(text.namespace_uri, text.name, text.attributes, pointer);
        check_extension_text(text.text, pointer);
        break;
    }
    }
}

// ---- The descriptor ----

// conforms_to: one of the four lists of profiles.
static void check_conforms_to(const std::vector<profiles::Profile> &conforms_to) {
    std::vector<std::vector<profiles::Profile>> permitted = {
        {profiles::Profile::WEB_SSO},
        {profiles::Profile::SAML2INT},
        {profiles::Profile::EIDAS},
        {profiles::Profile::SAML2INT, profiles::Profile::EIDAS},
    };
    for (const std::vector<profiles::Profile> &candidate : permitted) {
        if (candidate == conforms_to) {
            return;
        }
    }
    throw form_error("/conforms_to",
                     "the list is not [web_sso], [saml2int], [eidas] or [saml2int, eidas]");
}

// The entity ID. The JSON layer checks its form and its 1 to 1024 characters
// (descriptor_reflect.hpp). descriptor-ID-01 is the code of an entity ID of more than 1024
// bytes that the schema accepts, because the schema counts characters.
static void check_entity_id(const EntityId &entity_id) {
    if (entity_id.text.size() > MAX_ENTITY_ID_BYTES) {
        throw DescriptorError{{.code = CODE_ENTITY_ID_BYTES,
                               .pointer = "/entity_id",
                               .message = "the entity ID is more than 1024 bytes"}};
    }
    expect_xml_text(entity_id.text, "/entity_id", MAX_ENTITY_ID_BYTES);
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

// The members that both roles have, after `eidas`.
static void check_common_tail(const SamlForm &form) {
    const std::optional<std::vector<ExtensionElement1>> &role_extensions = role_extensions_of(form);
    if (role_extensions.has_value()) {
        check_extensions_1(role_extensions.value(), "/role_extensions");
    }
    const std::optional<Organization> &organization = organization_of(form);
    if (organization.has_value()) {
        check_organization(organization.value(), "/organization");
    }
    const std::optional<std::vector<Contact>> &contacts = contacts_of(form);
    if (contacts.has_value()) {
        expect_count(contacts.value().size(), 1, 32, "/contacts");
        for (size_t i = 0; i < contacts.value().size(); i++) {
            check_contact(contacts.value()[i], item_pointer("/contacts", i));
        }
    }
    const std::optional<Registration> &registration = registration_of(form);
    if (registration.has_value()) {
        check_registration(registration.value(), "/registration");
    }
    const std::optional<std::vector<DescriptorAttribute>> &entity_attributes =
        entity_attributes_of(form);
    if (entity_attributes.has_value()) {
        expect_count(entity_attributes.value().size(), 1, 64, "/entity_attributes");
        for (size_t i = 0; i < entity_attributes.value().size(); i++) {
            check_attribute(entity_attributes.value()[i], item_pointer("/entity_attributes", i));
        }
    }
    const std::optional<AlgorithmSupport> &algorithm_support = algorithm_support_of(form);
    if (algorithm_support.has_value()) {
        check_algorithm_support(algorithm_support.value(), "/algorithm_support");
    }
    const std::optional<std::vector<ExtensionElement1>> &entity_extensions =
        entity_extensions_of(form);
    if (entity_extensions.has_value()) {
        check_extensions_1(entity_extensions.value(), "/entity_extensions");
    }
}

// The members that both roles have, before `eidas`.
static void check_common_head(const SamlForm &form) {
    const std::optional<std::vector<SingleLogoutService>> &logout = single_logout_services_of(form);
    if (logout.has_value()) {
        expect_count(logout.value().size(), 1, 16, "/single_logout_services");
        for (size_t i = 0; i < logout.value().size(); i++) {
            check_single_logout_service(logout.value()[i],
                                        item_pointer("/single_logout_services", i));
        }
    }
    const std::optional<std::vector<std::string>> &name_id_formats = name_id_formats_of(form);
    if (name_id_formats.has_value()) {
        expect_count(name_id_formats.value().size(), 1, 16, "/name_id_formats");
        for (size_t i = 0; i < name_id_formats.value().size(); i++) {
            check_uri(name_id_formats.value()[i], item_pointer("/name_id_formats", i), 2048);
        }
        expect_unique_texts(name_id_formats.value(), "/name_id_formats");
    }
    const std::optional<UiInfo> &ui_info = ui_info_of(form);
    if (ui_info.has_value()) {
        check_ui_info(ui_info.value(), "/ui_info");
    }
}

static void check_sp_descriptor(const SpDescriptor &value) {
    check_conforms_to(value.conforms_to);
    check_entity_id(value.entity_id);
    check_keys(value.keys.items, "/keys");
    check_assertion_consumer_services(value.assertion_consumer_services,
                                      "/assertion_consumer_services");
    check_common_head(value);
    if (value.attribute_consuming_services.has_value()) {
        check_attribute_consuming_services(value.attribute_consuming_services.value(),
                                           "/attribute_consuming_services");
    }
    if (value.discovery_responses.has_value()) {
        check_discovery_responses(value.discovery_responses.value(), "/discovery_responses");
    }
    if (value.eidas.has_value()) {
        check_sp_eidas(value.eidas.value(), "/eidas");
        expect_eidas_named(value.conforms_to);
    }
}

static void check_idp_descriptor(const IdpDescriptor &value) {
    check_conforms_to(value.conforms_to);
    check_entity_id(value.entity_id);
    check_keys(value.keys.items, "/keys");
    expect_count(value.single_sign_on_services.size(), 1, 16, "/single_sign_on_services");
    for (size_t i = 0; i < value.single_sign_on_services.size(); i++) {
        check_single_sign_on_service(value.single_sign_on_services[i],
                                     item_pointer("/single_sign_on_services", i));
    }
    check_common_head(value);
    if (value.attributes.has_value()) {
        expect_count(value.attributes.value().size(), 1, 64, "/attributes");
        for (size_t i = 0; i < value.attributes.value().size(); i++) {
            check_attribute_declaration(value.attributes.value()[i],
                                        item_pointer("/attributes", i));
        }
    }
    if (value.scopes.has_value()) {
        check_scopes(value.scopes.value(), "/scopes");
    }
    if (value.disco_hints.has_value()) {
        check_disco_hints(value.disco_hints.value(), "/disco_hints");
    }
    if (value.eidas.has_value()) {
        check_idp_eidas(value.eidas.value(), "/eidas");
        expect_eidas_named(value.conforms_to);
    }
}

void check_descriptor(const SamlDescriptor &descriptor) {
    switch (role_of(descriptor.form)) {
    case SpDescriptor::role:
        check_sp_descriptor(std::get<SpDescriptor>(descriptor.form));
        break;
    case IdpDescriptor::role:
        check_idp_descriptor(std::get<IdpDescriptor>(descriptor.form));
        break;
    }
    check_common_tail(descriptor.form);
}

} // namespace json
