// The values of a JSON file of `saml-glovebox feed verify` and `saml-glovebox publish`
// (file_values.hpp): the problems of a value, and the refusal of a file for a problem.
#include "file_values.hpp"

#include <string_view>
#include <utility>

#include "../publish_common.hpp"

namespace json {

// ---- The file ----

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
Doc file_document(const std::string &text, const std::string &path) {
    Doc document = read_document(text);
    if (document == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::NOT_JSON,
            .message = "the file " + path + " is not JSON",
        };
    }
    return document;
}

// The kind of value of a problem "Could not cast to X".
static std::string kind_of_cast(const std::string &error) {
    if (error.starts_with("Could not cast to string")) {
        return "text";
    }
    if (error.starts_with("Could not cast to boolean")) {
        return "true or false";
    }
    if (error.starts_with("Could not cast to object")) {
        return "an object";
    }
    if (error.starts_with("Could not cast to array")) {
        return "a list";
    }
    if (error.starts_with("Could not cast to int") || error.starts_with("Could not cast to uint")) {
        return "an integer";
    }
    return "of a different type";
}

// The text after "<prefix>" up to the next "'" of `error`.
static std::string quoted_name(const std::string &error, const std::string &prefix) {
    size_t end = error.find('\'', prefix.size());
    return error.substr(prefix.size(), end - prefix.size());
}

// The message names the file, the problem and the place of the value: the members from the
// root, with "." between them. The text of the problem has "Failed to parse field 'name': "
// in front of the problem of a member, one time for each level.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
Refusal file_refusal(const std::string &path, const std::string &problem_text) {
    static const std::string FIELD = "Failed to parse field '";
    std::string place;
    size_t at = 0;
    while (problem_text.compare(at, FIELD.size(), FIELD) == 0) {
        size_t end = problem_text.find("': ", at + FIELD.size());
        if (end == std::string::npos) {
            break;
        }
        if (!place.empty()) {
            place += ".";
        }
        place += problem_text.substr(at + FIELD.size(), end - at - FIELD.size());
        at = end + 3;
    }
    std::string error = problem_text.substr(at);
    std::string file = "the file " + path;
    std::string where = place.empty() ? " at the root" : " at " + place;

    static const std::string UNKNOWN = "Value named '";
    if (error.starts_with(UNKNOWN)) {
        return Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::UNKNOWN_MEMBER,
            .message = file + " has a member that it must not have" + where + ": " +
                       quoted_name(error, UNKNOWN),
        };
    }
    static const std::string MISSING = "Field named '";
    if (error.starts_with(MISSING)) {
        return Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::MISSING_MEMBER,
            .message = file + " has no member " + quoted_name(error, MISSING) + where,
        };
    }
    size_t colon = error.find(": ");
    if (colon != std::string::npos) {
        const std::optional<ErrorDetail> detail =
            error_detail_from_text(std::string_view(error).substr(0, colon));
        if (detail.has_value()) {
            return Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = detail.value(),
                .message = file + " has a value that is not correct" + where + ": " +
                           error.substr(colon + 2),
            };
        }
    }
    return Refusal{
        .reason = ErrorReason::INVALID_PARAMS,
        .detail = ErrorDetail::WRONG_TYPE,
        .message = file + " has a value that is not correct" + where + ": the value must be " +
                   kind_of_cast(error),
    };
}

std::string file_text(yyjson_mut_doc *doc, yyjson_mut_val *root, yyjson_write_flag flags) {
    std::optional<std::string> text = write_document(doc, root, flags);
    if (!text.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::JSON,
            .message = "a JSON file cannot be written",
        };
    }
    return text.value();
}

// ---- Objects and lists ----

void read_file_members(yyjson_val *value, const std::vector<FileMember> &members) {
    if (!yyjson_is_obj(value)) {
        throw FileProblem{"Could not cast to object!"};
    }
    std::vector<bool> found(members.size(), false);
    for (const std::pair<std::string, yyjson_val *> &member : members_of(value)) {
        const std::string &name = member.first;
        // A member that is there two times has no reader the second time.
        size_t index = 0;
        while (index < members.size() && (found[index] || name != members[index].name)) {
            index++;
        }
        if (index == members.size()) {
            throw FileProblem{"Value named '" + name + "' not used."};
        }
        found[index] = true;
        try {
            members[index].read(member.second);
        } catch (const FileProblem &problem) {
            throw FileProblem{"Failed to parse field '" + name + "': " + problem.text};
        }
    }
    for (size_t index = 0; index < members.size(); index++) {
        if (!found[index] && members[index].required) {
            throw FileProblem{"Field named '" + std::string(members[index].name) + "' not found."};
        }
    }
}

void read_file_line(yyjson_val *value, const std::vector<FileValueReader> &items) {
    std::vector<yyjson_val *> values = file_items(value);
    for (size_t index = 0; index < values.size(); index++) {
        if (index == items.size()) {
            throw FileProblem{"Expected " + std::to_string(items.size()) +
                              " fields, but got at least one more."};
        }
        try {
            items[index](values[index]);
        } catch (const FileProblem &problem) {
            throw FileProblem{"Failed to parse field " + std::to_string(index) + ": " +
                              problem.text};
        }
    }
    if (values.size() < items.size()) {
        throw FileProblem{"Field " + std::to_string(values.size()) + " was required, but missing."};
    }
}

std::vector<yyjson_val *> file_items(yyjson_val *value) {
    if (!yyjson_is_arr(value)) {
        throw FileProblem{"Could not cast to array!"};
    }
    return items_of(value);
}

void check_file_item_count(size_t count, size_t min_items, size_t max_items) {
    if (count < min_items || count > max_items) {
        throw FileProblem{"out_of_range: the number of items is not permitted"};
    }
}

// ---- Values ----

std::string file_text_value(yyjson_val *value) {
    std::optional<std::string> text = text_of(value);
    if (!text.has_value()) {
        throw FileProblem{"Could not cast to string."};
    }
    return text.value();
}

std::string file_bounded_text(yyjson_val *value, size_t max_bytes) {
    std::optional<std::string> text = text_of(value);
    if (!text.has_value()) {
        throw FileProblem{"wrong_type: the value must be text"};
    }
    if (text.value().empty() || text.value().size() > max_bytes) {
        throw FileProblem{"out_of_range: the length of the text is not permitted"};
    }
    return text.value();
}

std::vector<std::string> file_bounded_texts(yyjson_val *value, size_t max_bytes) {
    std::vector<std::string> texts;
    for (yyjson_val *item : file_items(value)) {
        texts.push_back(file_bounded_text(item, max_bytes));
    }
    return texts;
}

std::vector<std::string> file_texts(yyjson_val *value) {
    std::vector<std::string> texts;
    for (yyjson_val *item : file_items(value)) {
        texts.push_back(file_text_value(item));
    }
    return texts;
}

bool file_flag(yyjson_val *value) {
    if (!yyjson_is_bool(value)) {
        throw FileProblem{"Could not cast to boolean."};
    }
    return yyjson_get_bool(value);
}

int64_t file_number(yyjson_val *value, int64_t minimum, int64_t maximum) {
    if (!yyjson_is_int(value)) {
        throw FileProblem{"wrong_type: the value must be an integer"};
    }
    // An integer that int64_t cannot hold is out of each range.
    std::optional<int64_t> number = integer_of(value);
    if (!number.has_value() || number.value() < minimum || number.value() > maximum) {
        throw FileProblem{"out_of_range: the number is out of range"};
    }
    return number.value();
}

size_t file_index(yyjson_val *value) {
    if (!yyjson_is_uint(value)) {
        throw FileProblem{"Could not cast to uint."};
    }
    return static_cast<size_t>(yyjson_get_uint(value));
}

std::string file_sha256(yyjson_val *value) {
    std::optional<std::string> text = text_of(value);
    if (!text.has_value() || !is_sha256_hex(text.value())) {
        throw FileProblem{
            "wrong_type: the value must be a SHA-256 as 64 lowercase hexadecimal digits"};
    }
    return text.value();
}

Time file_time(yyjson_val *value) {
    std::optional<std::string> text = text_of(value);
    if (!text.has_value()) {
        throw FileProblem{"wrong_type: the value must be a time in UTC"};
    }
    std::optional<Time> time = parse_time(text.value());
    if (!time.has_value()) {
        throw FileProblem{"wrong_type: the value must be a time in UTC"};
    }
    return time.value();
}

// ---- Write ----

yyjson_mut_val *optional_time_value(yyjson_mut_doc *doc, const std::optional<Time> &time) {
    if (!time.has_value()) {
        return yyjson_mut_null(doc);
    }
    return text_value(doc, time_text(time.value()));
}

yyjson_mut_val *optional_text_value(yyjson_mut_doc *doc, const std::optional<std::string> &text) {
    if (!text.has_value()) {
        return yyjson_mut_null(doc);
    }
    return text_value(doc, text.value());
}

} // namespace json
