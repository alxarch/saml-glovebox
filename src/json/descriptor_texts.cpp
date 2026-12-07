// The texts with a language, the organization, the contacts, the registration and the
// attributes of the entity; and the strings of the two enums that are not words.
//
// The parts of this group of the model (descriptor_reflect.hpp).
#include "descriptor_reflect.hpp"

namespace json {

std::string_view xsi_namespace_text(XsiNamespace namespace_uri) {
    switch (namespace_uri) {
    case XsiNamespace::XML_SCHEMA:
        return "http://www.w3.org/2001/XMLSchema";
    }
}

std::string_view assertion_consumer_binding_text(AssertionConsumerBinding binding) {
    switch (binding) {
    case AssertionConsumerBinding::POST:
        return "post";
    }
}

size_t text_characters(std::string_view text) {
    size_t count = 0;
    for (char character : text) {
        uint8_t byte = static_cast<uint8_t>(character);
        if ((byte & 0xC0) != 0x80) {
            count = count + 1;
        }
    }
    return count;
}

std::string short_prefix(std::string_view text) {
    const size_t MAX_PREFIX_BYTES = 32;
    if (text.size() <= MAX_PREFIX_BYTES) {
        return std::string(text);
    }
    // The prefix stops in front of a character, not in its bytes.
    size_t end = MAX_PREFIX_BYTES;
    while (end > 0 && (static_cast<uint8_t>(text[end]) & 0xC0) == 0x80) {
        end = end - 1;
    }
    return std::string(text.substr(0, end)) + "...";
}

template struct TextPart<EntityId, UriPattern, 1, 1024>;
template struct TextPart<HttpUrl, HttpUrlPattern, 1, 2048>;
template struct TextPart<Lang, LangPattern, 1, 64>;
template struct TextPart<Text, TextPattern, 1, 2048>;
template struct TextPart<EmailAddress, EmailPattern, 1, 1024>;
template struct TextPart<UtcTime, UtcTimePattern, 1, 20>;
template struct ListPart<LocalizedTexts>;
template struct ListPart<LocalizedUrls>;
template struct ListPart<Items<EmailAddress, 1, 8>>;
template struct ListPart<Items<Text, 1, 8>>;
template struct ListPart<Contacts>;
template struct StructPart<LocalizedText>;
template struct StructPart<LocalizedUrl>;
template struct StructPart<Organization>;
template struct StructPart<Contact>;
template struct StructPart<Registration>;
template struct UnionPart<DescriptorAttributeValue, JsonAttributeValue>;
template struct StructPart<DescriptorAttribute>;
template struct StructPart<AttributeDeclaration>;
template struct TextPart<AttributeValueText, AttributeValuePattern, 0, 4096>;
template struct ListPart<AttributeValues>;
template struct ListPart<EntityAttributes>;
template struct ListPart<AttributeDeclarations>;

} // namespace json
