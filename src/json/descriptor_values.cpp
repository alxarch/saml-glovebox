// The values of the JSON of the descriptor that each group of the model uses: the checks of
// each JSON type, the problems and their texts, the unions, the values with a form
// (EntityId, Uri, HttpUrl, Lang, Text, EndpointIndex), and the member `conforms_to`
// (descriptor_parts.hpp).
#include "descriptor_parts.hpp"

#include <cstdint>
#include <optional>

#include "../descriptor_forms.hpp"

namespace json {

// ---- The JSON types ----

Members expect_object(yyjson_val *value, const std::string &context) {
    if (!yyjson_is_obj(value)) {
        throw FormProblem{context + "Could not cast to object!"};
    }
    return members_of(value);
}

std::string member_context(const std::string &context, std::string_view name) {
    return context + "Failed to parse field '" + std::string(name) + "': ";
}

std::string item_context(const std::string &context, size_t index) {
    return context + "Array item " + std::to_string(index) + ": ";
}

FormProblem unused_member(const std::string &context, std::string_view name) {
    return FormProblem{context + "Value named '" + std::string(name) + "' not used."};
}

void expect_member(yyjson_val *object, const char *name, const std::string &context) {
    if (member_of(object, name) == nullptr) {
        throw FormProblem{context + "Field named '" + name + "' not found."};
    }
}

std::vector<yyjson_val *> expect_array(yyjson_val *value, const std::string &context) {
    if (!yyjson_is_arr(value)) {
        throw FormProblem{context + "Could not cast to array!"};
    }
    return items_of(value);
}

void expect_item_count(size_t count, size_t minimum, size_t maximum, const std::string &context) {
    if (count < minimum || count > maximum) {
        throw FormProblem{context + "the number of items is not permitted"};
    }
}

std::string read_string(yyjson_val *value, const std::string &context) {
    std::optional<std::string> text = text_of(value);
    if (!text.has_value()) {
        throw FormProblem{context + "Could not cast to string."};
    }
    return text.value();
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

// The first characters of a text for the message of a problem: 32 bytes at most, with "..."
// if the text is longer. A long value is not repeated in the message.
static std::string short_prefix(std::string_view text) {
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

std::string read_string_of(yyjson_val *value, size_t minimum, size_t maximum,
                           const std::string &context) {
    std::string text = read_string(value, context);
    size_t count = text_characters(text);
    if (count < minimum || count > maximum) {
        throw FormProblem{context + "the length of the text '" + short_prefix(text) +
                          "' is not permitted"};
    }
    return text;
}

bool read_bool(yyjson_val *value, const std::string &context) {
    if (!yyjson_is_bool(value)) {
        throw FormProblem{context + "Could not cast to boolean."};
    }
    return yyjson_get_bool(value);
}

int64_t read_number(yyjson_val *value, int64_t minimum, int64_t maximum,
                    const std::string &context) {
    if (!yyjson_is_int(value)) {
        throw FormProblem{context + "Could not cast to int."};
    }
    // yyjson gives a whole number above INT64_MAX as a negative number here: it is out of
    // each range of the descriptor, and the message has the negative number.
    int64_t number = yyjson_get_sint(value);
    if (number < minimum || number > maximum) {
        throw FormProblem{context + "the number " + std::to_string(number) + " is out of range"};
    }
    return number;
}

FormProblem wrong_form(const std::string &context, std::string_view text, std::string_view form) {
    return FormProblem{context + "the text '" + short_prefix(text) +
                       "' does not have the form of " + std::string(form)};
}

FormProblem not_a_word(const std::string &context) {
    return FormProblem{context + "the text is not a word of the list"};
}

// ---- The unions ----

std::string read_union_tag(yyjson_val *value, const char *tag, const std::string &context) {
    if (!yyjson_is_obj(value)) {
        throw FormProblem{context + "Could not cast to object!"};
    }
    std::optional<std::string> word = text_of(member_of(value, tag));
    if (!word.has_value()) {
        throw FormProblem{context + "Could not parse tagged union: Could not find field '" + tag +
                          "' or type of field was not a string."};
    }
    return word.value();
}

std::string form_context(const std::string &context, std::string_view tag, std::string_view word) {
    return context + "Could not parse tagged union with discriminator " + std::string(tag) + " '" +
           std::string(word) + "': ";
}

FormProblem unknown_form(const std::string &context, std::string_view tag, std::string_view word,
                         std::string_view words) {
    return FormProblem{context + "Could not parse tagged union, could not match " +
                       std::string(tag) + " '" + std::string(word) +
                       "'. The following tags are allowed: " + std::string(words)};
}

// ---- The values with a form ----

EntityId read_entity_id(yyjson_val *value, const std::string &context) {
    std::string text = read_string_of(value, 1, 1024, context);
    if (!is_uri(text)) {
        throw wrong_form(context, text, "an absolute URI");
    }
    return EntityId{.text = text};
}

Uri read_uri(yyjson_val *value, const std::string &context) {
    std::string text = read_string_of(value, 1, 2048, context);
    if (!is_uri(text)) {
        throw wrong_form(context, text, "an absolute URI");
    }
    return Uri{.text = text};
}

HttpUrl read_http_url(yyjson_val *value, const std::string &context) {
    std::string text = read_string_of(value, 1, 2048, context);
    if (!is_http_url(text)) {
        throw wrong_form(context, text, "an http or https URL");
    }
    return HttpUrl{.text = text};
}

Lang read_lang(yyjson_val *value, const std::string &context) {
    std::string text = read_string_of(value, 1, 64, context);
    if (!is_lang(text)) {
        throw wrong_form(context, text, "a language tag");
    }
    return Lang{.text = text};
}

Text read_text(yyjson_val *value, const std::string &context) {
    std::string text = read_string_of(value, 1, 2048, context);
    if (!is_text(text)) {
        throw wrong_form(context, text, "a text with no white space at its ends");
    }
    return Text{.text = text};
}

EndpointIndex read_endpoint_index(yyjson_val *value, const std::string &context) {
    return EndpointIndex{.number = read_number(value, 0, 65535, context)};
}

std::vector<profiles::Profile> read_conforms_to(yyjson_val *value, const std::string &context) {
    std::vector<profiles::Profile> list;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        const std::string inner = item_context(context, index);
        std::optional<profiles::Profile> profile =
            profiles::from_text(read_string(items[index], inner));
        if (!profile.has_value()) {
            throw not_a_word(inner);
        }
        list.push_back(profile.value());
    }
    return list;
}

// ---- Write ----

void put_list(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name, yyjson_mut_val *list) {
    if (yyjson_mut_arr_size(list) == 0) {
        return;
    }
    put_value(doc, object, name, list);
}

} // namespace json
