// The values of a JSON file of `saml-glovebox feed verify` and `saml-glovebox publish`, for
// publish.cpp and publish_request.cpp only. No other directory includes this header.
//
// A function that reads a value throws a FileProblem for a value that is not correct. The
// decode function of the file catches it and throws the Refusal "invalid_params" that
// names the file, the problem and the place of the value (file_refusal).
//
// The text of a FileProblem has a fixed form, and file_refusal reads it:
// - "Failed to parse field 'NAME': TEXT": the problem TEXT of the member NAME of an object,
//   one time for each level;
// - "Value named 'NAME' not used.": the object must not have the member NAME, or has it
//   two times;
// - "Field named 'NAME' not found.": the object does not have the member NAME;
// - "DETAIL: MESSAGE": a value against a limit of this project, with the detail word of the
//   refusal ("wrong_type", "out_of_range") and the end of its message;
// - "Could not cast to X": a value that is not a JSON value of the kind X.
// Each other text is a value of a different type. The name of a member of a file can be
// each text, and it is a part of the text of the problem: do not change a text of a
// problem, or the refusal of a file with such a name changes.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "../publish.hpp"
#include "../refusal.hpp"
#include "yy.hpp"

namespace json {

// The largest whole number of a file.
const int64_t MAX_FILE_NUMBER = INT64_MAX;

// A value of a file that is not correct.
struct FileProblem {
    std::string text;
};

// The function that reads the value of one member of an object, or of one item of a line.
// It throws a FileProblem for a value that is not correct.
using FileValueReader = std::function<void(yyjson_val *)>;

// A member that an object of a file can have.
struct FileMember {
    // The name of the member: a text constant.
    const char *name;
    FileValueReader read;
    // False for a member that the object can be without.
    bool required = true;
};

// ---- The file ----

// The document of the JSON text of the file `path`. Throws the Refusal "invalid_params"
// with the detail "not_json" for text that is not JSON.
Doc file_document(const std::string &text, const std::string &path);

// The refusal "invalid_params" for the text of a FileProblem of the file `path`.
Refusal file_refusal(const std::string &path, const std::string &problem_text);

// The JSON text of `root`, a value of `doc`. Throws an internal error if yyjson cannot
// write it.
std::string file_text(yyjson_mut_doc *doc, yyjson_mut_val *root, yyjson_write_flag flags);

// ---- Objects and lists ----

// Reads the object `value` with the members `members`. It calls the reader of each member
// of the object, in the order of the JSON text. Throws a FileProblem if the value is not
// an object, for the first member in the order of the text that is not in `members`, that
// is there two times, or whose reader throws, and then for the first required member of
// `members` that the object does not have.
void read_file_members(yyjson_val *value, const std::vector<FileMember> &members);

// Reads the array `value` of a line of a JSON Lines file: the reader `items[i]` gets the
// item i. Throws a FileProblem if the value is not an array, for the first item whose
// reader throws, and for an array with more or fewer items than `items`.
void read_file_line(yyjson_val *value, const std::vector<FileValueReader> &items);

// The items of the array `value`. Throws a FileProblem if the value is not an array.
std::vector<yyjson_val *> file_items(yyjson_val *value);

// Throws a FileProblem if a list with `count` items must have from `min_items` to
// `max_items` items and does not. A list is examined after its items.
void check_file_item_count(size_t count, size_t min_items, size_t max_items);

// ---- Values ----
// Each function throws a FileProblem for a value that it does not give.

// A text.
std::string file_text_value(yyjson_val *value);

// A text with 1 to `max_bytes` bytes.
std::string file_bounded_text(yyjson_val *value, size_t max_bytes);

// A list of texts with 1 to `max_bytes` bytes each.
std::vector<std::string> file_bounded_texts(yyjson_val *value, size_t max_bytes);

// A list of texts.
std::vector<std::string> file_texts(yyjson_val *value);

// true or false.
bool file_flag(yyjson_val *value);

// An integer from `minimum` to `maximum`.
int64_t file_number(yyjson_val *value, int64_t minimum, int64_t maximum);

// An integer that is not negative, as an index.
size_t file_index(yyjson_val *value);

// A SHA-256 as 64 lowercase hexadecimal digits.
std::string file_sha256(yyjson_val *value);

// A time in UTC, to the second.
Time file_time(yyjson_val *value);

// ---- Write ----

// A JSON string with the UTC text of `time`, or null for no time.
yyjson_mut_val *optional_time_value(yyjson_mut_doc *doc, const std::optional<Time> &time);

// A JSON string with a copy of `text`, or null for no text.
yyjson_mut_val *optional_text_value(yyjson_mut_doc *doc, const std::optional<std::string> &text);

} // namespace json
