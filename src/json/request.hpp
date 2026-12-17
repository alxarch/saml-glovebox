// The JSON-RPC 2.0 envelope: a request line, and the lines of an error and of the OpenRPC
// document. SPECIFICATION.md, section 4.2. The result of each method is in encode.hpp.
#pragma once

#include <string>

#include "../mode.hpp"
#include "../refusal.hpp"

namespace json {

// The parts of a request line that passed the checks of JSON-RPC 2.0.
struct Request {
    // The ID of the request as JSON text: a JSON string or a JSON number, as the request
    // has it. The response has the same value.
    std::string id;
    std::string method;
};

// Reads a request line and checks it as SPECIFICATION.md, section 4.2, tells: a JSON object
// with jsonrpc "2.0", an ID that is text or a number, a method that is text, and `params`
// that is an object if it is there. Throws a Refusal for the first problem. The parameters
// are read by the decoder of the method (decode.hpp), from the same line.
Request read_request(const std::string &line);

// The ID of a request line as JSON text, for the response to a line with a problem. "" if
// the line is not a JSON object with an ID that is text or a number.
std::string read_request_id(const std::string &line);

// The response line for an error. `id` is the ID as JSON text, or "" for the ID null.
// If the line cannot be written, returns a constant internal-error response, never "".
std::string write_error_response(const std::string &id, const Refusal &refusal);

// Reads the OpenRPC document that the build put in the executable. Call it one time at
// start. Throws a Refusal if the document is not JSON.
void load_openrpc();

// The response line of rpc.discover: the OpenRPC document of this interface, with only the
// methods of `mode`. The LEGACY mode keeps the full document. `self_metadata` controls
// metadata.sign in the sp and idp modes.
std::string write_openrpc_response(const std::string &id, Mode mode, bool self_metadata);

} // namespace json
