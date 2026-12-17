// The place where the JSON of a request becomes the structs of a method, and the struct of
// its result becomes the JSON of the response.
#pragma once

#include <string>

#include "../json/request.hpp"
#include "../mode.hpp"

namespace rpc {

// Reads the OpenRPC document that the build put in the executable. Call it one time at
// start. Throws a Refusal if the document is not JSON.
void load_schema();

// The bytes of the OpenRPC document, for `saml-glovebox schema openrpc`.
std::string schema_text();

// Calls the method of `request`, a request of the line `line`: reads the parameters of the
// line into the struct of the method, calls the method, and gives the response line with
// its result. Throws a Refusal if the method does not exist, if the parameters are not
// correct, or if the method cannot do the request.
std::string call_method(const json::Request &request, const std::string &line, Mode mode);

} // namespace rpc
