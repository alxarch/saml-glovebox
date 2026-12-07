// The levels of a JSON text, counted on its bytes before a library reads it.
#pragma once

#include <cstddef>
#include <string_view>

namespace json {

// The deepest level of arrays and objects in JSON text: 1 for `{}`, 2 for `{"a": []}`.
// It reads the bytes and builds nothing, so it is safe for text of each depth. Brackets in
// a JSON string do not count.
size_t json_depth(std::string_view text);

} // namespace json
