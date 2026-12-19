// yyjson, the JSON library of the executable, for the files of src/json only. No other
// directory includes this header: the rest of the program calls the functions of the other
// headers of src/json, which take and give structs and text. src/libraries.cpp includes
// <yyjson.h> only for the version word.
//
// A document that is read (yyjson_doc, yyjson_val) cannot be changed. A document that the
// program builds (yyjson_mut_doc, yyjson_mut_val) owns each value that is made with it.
//
// The name of a member in the put_ functions is a `const char *` that yyjson does not
// copy: give a text constant ("name"), not the c_str() of a std::string.
#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <yyjson.h>

namespace json {

// ---- The documents ----

struct ReleaseDoc {
    void operator()(yyjson_doc *document) const {
        yyjson_doc_free(document);
    }
};
// A JSON document that yyjson read.
using Doc = std::unique_ptr<yyjson_doc, ReleaseDoc>;

struct ReleaseMutDoc {
    void operator()(yyjson_mut_doc *document) const {
        yyjson_mut_doc_free(document);
    }
};
// A JSON document that the program builds.
using MutDoc = std::unique_ptr<yyjson_mut_doc, ReleaseMutDoc>;

// The document of `text`, or nullptr if the text is not strict JSON in UTF-8: yyjson
// refuses comments, a comma at the end, NaN, and bytes after the value.
Doc read_document(std::string_view text);

// A new document with no root.
MutDoc new_document();

// The JSON text of `root`, a value of `doc`, or nothing if yyjson cannot write it: a text
// that is not UTF-8. `flags` are the flags of yyjson_mut_write, for example
// YYJSON_WRITE_PRETTY_TWO_SPACES.
std::optional<std::string> write_document(yyjson_mut_doc *doc, yyjson_mut_val *root,
                                          yyjson_write_flag flags = 0);

// ---- Read ----

// The member `name` of `object`, or nullptr if `object` is not a JSON object (also
// nullptr) or does not have the member. For a name that is there two times, the first.
yyjson_val *member_of(yyjson_val *object, std::string_view name);

// The members of `object` in the order of the text, or no members if it is not a JSON
// object. A name that is there two times is two items.
std::vector<std::pair<std::string, yyjson_val *>> members_of(yyjson_val *object);

// The items of `array` in order, or no items if it is not a JSON array.
std::vector<yyjson_val *> items_of(yyjson_val *array);

// The text of `value`, or nothing if it is not a JSON string (also nullptr).
std::optional<std::string> text_of(yyjson_val *value);

// The whole number of `value` if it is a JSON integer that int64_t holds, or nothing. Each
// read of a JSON integer uses it: yyjson gives a number above INT64_MAX as a negative one.
std::optional<int64_t> integer_of(yyjson_val *value);

// ---- Write ----

// A JSON string with a copy of `text`.
yyjson_mut_val *text_value(yyjson_mut_doc *doc, std::string_view text);

// A JSON array with a string for each text.
yyjson_mut_val *texts_value(yyjson_mut_doc *doc, const std::vector<std::string> &texts);

// Each function adds the member `name` at the end of `object`. A put_optional_ function
// adds nothing for no value. put_text_or_null adds null for no value: only the CAS files and
// the results of the publication methods have null for "no value".
void put_value(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
               yyjson_mut_val *value);
void put_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name, std::string_view text);
void put_integer(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name, int64_t number);
void put_bool(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name, bool flag);
void put_texts(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
               const std::vector<std::string> &texts);
void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                       const std::optional<std::string> &text);
void put_text_or_null(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                      const std::optional<std::string> &text);
void put_optional_integer(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                          const std::optional<int64_t> &number);
void put_optional_bool(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                       const std::optional<bool> &flag);

// ---- The response of JSON-RPC 2.0 ----

// The value of the ID `id`, the JSON text of a request ID (Request::id): a JSON string or
// a JSON number, with the type that the request gave it. null for "" and for a text that
// is not an ID.
yyjson_mut_val *id_value(yyjson_mut_doc *doc, const std::string &id);

// The response line {"jsonrpc":"2.0","id":ID,"result":RESULT} for the request with the ID
// `id`. `result` is a value of `doc`. Throws the Refusal "internal_error" if the line
// cannot be written.
std::string result_response(yyjson_mut_doc *doc, const std::string &id, yyjson_mut_val *result);

} // namespace json
