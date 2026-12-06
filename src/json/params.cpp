#include <cstdint>

#include "params.hpp"

#include "../refusal.hpp"

namespace json {

void allow_params(yyjson_val *params, const std::vector<std::string> &names) {
    if (params == nullptr) {
        return;
    }
    yyjson_obj_iter members = yyjson_obj_iter_with(params);
    for (;;) {
        yyjson_val *key = yyjson_obj_iter_next(&members);
        if (key == nullptr) {
            return;
        }
        std::string name(yyjson_get_str(key), yyjson_get_len(key));
        bool known = false;
        for (const std::string &allowed : names) {
            if (name == allowed) {
                known = true;
            }
        }
        if (!known) {
            throw invalid_params("unknown_parameter", "the method does not have this parameter");
        }
    }
}

std::string require_text(yyjson_val *params, const std::string &name) {
    yyjson_val *value = yyjson_obj_getn(params, name.data(), name.size());
    if (value == nullptr) {
        throw invalid_params("missing_parameter", "a necessary parameter is missing: " + name);
    }
    if (!yyjson_is_str(value)) {
        throw invalid_params("wrong_type", "the parameter must be text: " + name);
    }
    return std::string(yyjson_get_str(value), yyjson_get_len(value));
}

int64_t require_integer(yyjson_val *params, const std::string &name, int64_t minimum,
                        int64_t maximum) {
    yyjson_val *value = yyjson_obj_getn(params, name.data(), name.size());
    if (value == nullptr) {
        throw invalid_params("missing_parameter", "a necessary parameter is missing: " + name);
    }
    if (!yyjson_is_int(value)) {
        throw invalid_params("wrong_type", "the parameter must be an integer: " + name);
    }
    // A number that is too large for a signed integer is an unsigned integer in yyjson.
    if (yyjson_is_uint(value) && yyjson_get_uint(value) > static_cast<uint64_t>(maximum)) {
        throw invalid_params("out_of_range", "the parameter is out of range: " + name);
    }
    int64_t number = yyjson_get_sint(value);
    if (number < minimum || number > maximum) {
        throw invalid_params("out_of_range", "the parameter is out of range: " + name);
    }
    return number;
}

std::optional<std::string> optional_text(yyjson_val *params, const std::string &name,
                                         size_t max_bytes) {
    yyjson_val *value = yyjson_obj_getn(params, name.data(), name.size());
    if (value == nullptr) {
        return std::nullopt;
    }
    if (!yyjson_is_str(value)) {
        throw invalid_params("wrong_type", "the parameter must be text: " + name);
    }
    std::string text(yyjson_get_str(value), yyjson_get_len(value));
    if (text.empty() || text.size() > max_bytes) {
        throw invalid_params("out_of_range",
                             "the length of the parameter is not permitted: " + name);
    }
    return text;
}

std::optional<bool> optional_bool(yyjson_val *object, const std::string &name) {
    yyjson_val *value = yyjson_obj_getn(object, name.data(), name.size());
    if (value == nullptr) {
        return std::nullopt;
    }
    if (!yyjson_is_bool(value)) {
        throw invalid_params("wrong_type", "the parameter must be true or false: " + name);
    }
    return yyjson_get_bool(value);
}

std::optional<int64_t> optional_integer(yyjson_val *object, const std::string &name,
                                        int64_t minimum, int64_t maximum) {
    if (yyjson_obj_getn(object, name.data(), name.size()) == nullptr) {
        return std::nullopt;
    }
    return require_integer(object, name, minimum, maximum);
}

yyjson_val *optional_object(yyjson_val *object, const std::string &name) {
    yyjson_val *value = yyjson_obj_getn(object, name.data(), name.size());
    if (value != nullptr && !yyjson_is_obj(value)) {
        throw invalid_params("wrong_type", "the parameter must be an object: " + name);
    }
    return value;
}

yyjson_val *optional_array(yyjson_val *object, const std::string &name) {
    yyjson_val *value = yyjson_obj_getn(object, name.data(), name.size());
    if (value != nullptr && !yyjson_is_arr(value)) {
        throw invalid_params("wrong_type", "the parameter must be a list: " + name);
    }
    return value;
}

std::vector<yyjson_val *> array_items(yyjson_val *array) {
    std::vector<yyjson_val *> items;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(array);
    for (;;) {
        yyjson_val *item = yyjson_arr_iter_next(&iterator);
        if (item == nullptr) {
            return items;
        }
        items.push_back(item);
    }
}

std::vector<std::string> optional_texts(yyjson_val *object, const std::string &name,
                                        size_t max_bytes) {
    std::vector<std::string> texts;
    for (yyjson_val *item : array_items(optional_array(object, name))) {
        if (!yyjson_is_str(item)) {
            throw invalid_params("wrong_type", "the parameter must be a list of text: " + name);
        }
        std::string text(yyjson_get_str(item), yyjson_get_len(item));
        if (text.empty() || text.size() > max_bytes) {
            throw invalid_params("out_of_range", "the length of a text is not permitted: " + name);
        }
        texts.push_back(text);
    }
    return texts;
}

} // namespace json
