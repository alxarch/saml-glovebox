#include "levels.hpp"

namespace json {

size_t json_depth(std::string_view text) {
    size_t depth = 0;
    size_t deepest = 0;
    bool in_string = false;
    bool escaped = false;
    for (char character : text) {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (character == '\\') {
                escaped = true;
            } else if (character == '"') {
                in_string = false;
            }
        } else if (character == '"') {
            in_string = true;
        } else if (character == '{' || character == '[') {
            depth = depth + 1;
            if (depth > deepest) {
                deepest = depth;
            }
        } else if ((character == '}' || character == ']') && depth > 0) {
            depth = depth - 1;
        }
    }
    return deepest;
}

} // namespace json
