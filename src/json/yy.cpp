#include "yy.hpp"

#include <cstdlib>

#include "../refusal.hpp"

namespace json {

Doc read_document(std::string_view text) {
    // yyjson does not change the text without the flag YYJSON_READ_INSITU.
    char *bytes = const_cast<char *>(text.data());
    return Doc(yyjson_read_opts(bytes, text.size(), 0, nullptr, nullptr));
}

MutDoc new_document() {
    return MutDoc(yyjson_mut_doc_new(nullptr));
}

std::optional<std::string> write_document(yyjson_mut_doc *doc, yyjson_mut_val *root,
                                          yyjson_write_flag flags) {
    yyjson_mut_doc_set_root(doc, root);
    size_t size = 0;
    char *bytes = yyjson_mut_write_opts(doc, flags, nullptr, &size, nullptr);
    if (bytes == nullptr) {
        return std::nullopt;
    }
    std::string text(bytes, size);
    // yyjson made the text with malloc.
    std::free(bytes);
    return text;
}

yyjson_val *member_of(yyjson_val *object, std::string_view name) {
    return yyjson_obj_getn(object, name.data(), name.size());
}

std::vector<std::pair<std::string, yyjson_val *>> members_of(yyjson_val *object) {
    std::vector<std::pair<std::string, yyjson_val *>> members;
    if (!yyjson_is_obj(object)) {
        return members;
    }
    yyjson_obj_iter iterator = yyjson_obj_iter_with(object);
    for (;;) {
        yyjson_val *key = yyjson_obj_iter_next(&iterator);
        if (key == nullptr) {
            return members;
        }
        members.emplace_back(std::string(yyjson_get_str(key), yyjson_get_len(key)),
                             yyjson_obj_iter_get_val(key));
    }
}

std::vector<yyjson_val *> items_of(yyjson_val *array) {
    std::vector<yyjson_val *> items;
    if (!yyjson_is_arr(array)) {
        return items;
    }
    yyjson_arr_iter iterator = yyjson_arr_iter_with(array);
    for (;;) {
        yyjson_val *item = yyjson_arr_iter_next(&iterator);
        if (item == nullptr) {
            return items;
        }
        items.push_back(item);
    }
}

std::optional<std::string> text_of(yyjson_val *value) {
    if (!yyjson_is_str(value)) {
        return std::nullopt;
    }
    return std::string(yyjson_get_str(value), yyjson_get_len(value));
}

std::optional<int64_t> integer_of(yyjson_val *value) {
    if (yyjson_is_sint(value)) {
        return yyjson_get_sint(value);
    }
    // A whole number that is not negative is an unsigned integer in yyjson.
    if (yyjson_is_uint(value) && yyjson_get_uint(value) <= static_cast<uint64_t>(INT64_MAX)) {
        return static_cast<int64_t>(yyjson_get_uint(value));
    }
    return std::nullopt;
}

yyjson_mut_val *text_value(yyjson_mut_doc *doc, std::string_view text) {
    return yyjson_mut_strncpy(doc, text.data(), text.size());
}

yyjson_mut_val *texts_value(yyjson_mut_doc *doc, const std::vector<std::string> &texts) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const std::string &text : texts) {
        yyjson_mut_arr_append(array, text_value(doc, text));
    }
    return array;
}

void put_value(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
               yyjson_mut_val *value) {
    yyjson_mut_obj_add_val(doc, object, name, value);
}

void put_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
              std::string_view text) {
    yyjson_mut_obj_add_strncpy(doc, object, name, text.data(), text.size());
}

void put_integer(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name, int64_t number) {
    yyjson_mut_obj_add_int(doc, object, name, number);
}

void put_bool(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name, bool flag) {
    yyjson_mut_obj_add_bool(doc, object, name, flag);
}

void put_texts(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
               const std::vector<std::string> &texts) {
    put_value(doc, object, name, texts_value(doc, texts));
}

void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                       const std::optional<std::string> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value());
    }
}

void put_text_or_null(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                      const std::optional<std::string> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value());
    } else {
        put_value(doc, object, name, yyjson_mut_null(doc));
    }
}

void put_optional_integer(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                          const std::optional<int64_t> &number) {
    if (number.has_value()) {
        put_integer(doc, object, name, number.value());
    }
}

void put_optional_bool(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                       const std::optional<bool> &flag) {
    if (flag.has_value()) {
        put_bool(doc, object, name, flag.value());
    }
}

yyjson_mut_val *id_value(yyjson_mut_doc *doc, const std::string &id) {
    Doc read = read_document(id);
    yyjson_val *root = yyjson_doc_get_root(read.get());
    if (!yyjson_is_str(root) && !yyjson_is_num(root)) {
        return yyjson_mut_null(doc);
    }
    return yyjson_val_mut_copy(doc, root);
}

std::string result_response(yyjson_mut_doc *doc, const std::string &id, yyjson_mut_val *result) {
    yyjson_mut_val *response = yyjson_mut_obj(doc);
    put_text(doc, response, "jsonrpc", "2.0");
    put_value(doc, response, "id", id_value(doc, id));
    put_value(doc, response, "result", result);
    std::optional<std::string> line = write_document(doc, response);
    if (!line.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::RESPONSE,
            .message = "the response cannot be written as JSON",
        };
    }
    return line.value();
}

} // namespace json
