// The values of the JSON of the descriptor that each group of the model uses: the checks of
// each JSON type, the problems and their texts, the unions, the values with a form
// (EntityId, Uri, HttpUrl, Lang, Text, EndpointIndex), and the member `conforms_to`
// (descriptor_parts.hpp).
#include "descriptor_parts.hpp"

#include <cstdint>
#include <optional>

#include "descriptor_checks.hpp"

#include "../descriptor_forms.hpp"
#include "../text.hpp"

namespace json {

// ---- The JSON types ----

FormProblem problem_at(const Context &context, std::string_view message) {
    return FormProblem{.message = context.text + std::string(message), .pointer = context.pointer};
}

Members expect_object(yyjson_val *value, const Context &context) {
    if (!yyjson_is_obj(value)) {
        throw problem_at(context, "Could not cast to object!");
    }
    return members_of(value);
}

Context member_context(const Context &context, std::string_view name) {
    return Context{.text = context.text + "Failed to parse field '" + std::string(name) + "': ",
                   .pointer = member_pointer(context.pointer, name)};
}

Context item_context(const Context &context, size_t index) {
    return Context{.text = context.text + "Array item " + std::to_string(index) + ": ",
                   .pointer = item_pointer(context.pointer, index)};
}

// The problem `message` of the member `name` of the object at `context`. The message names
// the member itself, so it does not have the text of member_context.
static FormProblem member_problem(const Context &context, std::string_view name,
                                  const std::string &message) {
    return FormProblem{.message = context.text + message,
                       .pointer = member_pointer(context.pointer, name)};
}

FormProblem unused_member(const Context &context, std::string_view name) {
    return member_problem(context, name, "Value named '" + std::string(name) + "' not used.");
}

void expect_member(yyjson_val *object, const char *name, const Context &context) {
    if (member_of(object, name) == nullptr) {
        throw member_problem(context, name, "Field named '" + std::string(name) + "' not found.");
    }
}

std::vector<yyjson_val *> expect_array(yyjson_val *value, const Context &context) {
    if (!yyjson_is_arr(value)) {
        throw problem_at(context, "Could not cast to array!");
    }
    return items_of(value);
}

void expect_item_count(size_t count, size_t minimum, size_t maximum, const Context &context) {
    if (count < minimum || count > maximum) {
        throw problem_at(context, "the number of items is not permitted");
    }
}

std::string read_string(yyjson_val *value, const Context &context) {
    std::optional<std::string> text = text_of(value);
    if (!text.has_value()) {
        throw problem_at(context, "Could not cast to string.");
    }
    return text.value();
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
                           const Context &context) {
    std::string text = read_string(value, context);
    size_t count = text_characters(text);
    if (count < minimum || count > maximum) {
        throw problem_at(context,
                         "the length of the text '" + short_prefix(text) + "' is not permitted");
    }
    return text;
}

bool read_bool(yyjson_val *value, const Context &context) {
    if (!yyjson_is_bool(value)) {
        throw problem_at(context, "Could not cast to boolean.");
    }
    return yyjson_get_bool(value);
}

int64_t read_number(yyjson_val *value, int64_t minimum, int64_t maximum, const Context &context) {
    if (!yyjson_is_int(value)) {
        throw problem_at(context, "Could not cast to int.");
    }
    std::optional<int64_t> number = integer_of(value);
    if (!number.has_value()) {
        throw problem_at(context, "the number is out of range");
    }
    if (number.value() < minimum || number.value() > maximum) {
        throw problem_at(context,
                         "the number " + std::to_string(number.value()) + " is out of range");
    }
    return number.value();
}

FormProblem wrong_form(const Context &context, std::string_view text, std::string_view form) {
    return problem_at(context, "the text '" + short_prefix(text) + "' does not have the form of " +
                                   std::string(form));
}

FormProblem not_a_word(const Context &context) {
    return problem_at(context, "the text is not a word of the list");
}

// ---- The unions ----

std::string read_union_tag(yyjson_val *value, const char *tag, const Context &context) {
    if (!yyjson_is_obj(value)) {
        throw problem_at(context, "Could not cast to object!");
    }
    std::optional<std::string> word = text_of(member_of(value, tag));
    if (!word.has_value()) {
        throw member_problem(context, tag,
                             "Could not parse tagged union: Could not find field '" +
                                 std::string(tag) + "' or type of field was not a string.");
    }
    return word.value();
}

Context form_context(const Context &context, std::string_view tag, std::string_view word) {
    return Context{.text = context.text + "Could not parse tagged union with discriminator " +
                           std::string(tag) + " '" + std::string(word) + "': ",
                   .pointer = context.pointer};
}

FormProblem unknown_form(const Context &context, std::string_view tag, std::string_view word,
                         std::string_view words) {
    return problem_at(context, "Could not parse tagged union, could not match " + std::string(tag) +
                                   " '" + std::string(word) +
                                   "'. The following tags are allowed: " + std::string(words));
}

// ---- The values with a form ----

EntityId read_entity_id(yyjson_val *value, const Context &context) {
    std::string text = read_string_of(value, 1, 1024, context);
    if (!is_uri(text)) {
        throw wrong_form(context, text, "an absolute URI");
    }
    return EntityId{.text = text};
}

Uri read_uri(yyjson_val *value, const Context &context) {
    std::string text = read_string_of(value, 1, 2048, context);
    if (!is_uri(text)) {
        throw wrong_form(context, text, "an absolute URI");
    }
    return Uri{.text = text};
}

HttpUrl read_http_url(yyjson_val *value, const Context &context) {
    std::string text = read_string_of(value, 1, 2048, context);
    if (!is_http_url(text)) {
        throw wrong_form(context, text, "an http or https URL");
    }
    return HttpUrl{.text = text};
}

Lang read_lang(yyjson_val *value, const Context &context) {
    std::string text = read_string_of(value, 1, 64, context);
    if (!is_lang(text)) {
        throw wrong_form(context, text, "a language tag");
    }
    return Lang{.text = text};
}

Text read_text(yyjson_val *value, const Context &context) {
    std::string text = read_string_of(value, 1, 2048, context);
    if (!is_text(text)) {
        throw wrong_form(context, text, "a text with no white space at its ends");
    }
    return Text{.text = text};
}

EndpointIndex read_endpoint_index(yyjson_val *value, const Context &context) {
    return EndpointIndex{.number = read_number(value, 0, 65535, context)};
}

std::vector<profiles::Profile> read_conforms_to(yyjson_val *value, const Context &context) {
    std::vector<profiles::Profile> list;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        const Context inner = item_context(context, index);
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
