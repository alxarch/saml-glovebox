// One JSON-RPC 2.0 request line to one response line. SPECIFICATION.md, section 4.2.
#pragma once

#include <cstdint>
#include <string>

#include "../mode.hpp"

namespace rpc {

// The response to one request line, and what the log needs.
struct Handled {
    // The JSON text of the response, with no line feed.
    std::string response;
    // The ID of the request as JSON text, or "" if the line has no ID that could be read.
    std::string id;
    // The method of the request, or "" if the line has none that could be read.
    std::string method;
    // 0 for a result, or the code of the error.
    int32_t code = 0;
};

// Does the request of one line. It always returns a response: each error is a JSON-RPC
// error in the response. The LEGACY mode is the internal context of the C++ tests.
Handled handle_line(const std::string &line, Mode mode = Mode::LEGACY);

// The response for a line that was more than MAX_REQUEST_BYTES and was not read.
Handled handle_too_long_line();

} // namespace rpc
