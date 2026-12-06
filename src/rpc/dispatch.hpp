// The place where the JSON of a request becomes the structs of a method, and the struct of
// its result becomes the JSON of the response.
#pragma once

#include <string>

#include <yyjson.h>

namespace rpc {

// Reads the OpenRPC document that the build put in the executable. Call it one time at
// start. Throws a Refusal if the document is not JSON.
void load_schema();

// The bytes of the OpenRPC document, for `saml-glovebox --schema`.
std::string schema_text();

// Calls the method `name` with the parameters `params` (a JSON object, or nullptr): reads
// the parameters into the struct of the method, calls the method, and makes the JSON of
// its result in `response`. Throws a Refusal if the method does not exist, if the
// parameters are not correct, or if the method cannot do the request.
yyjson_mut_val *call_method(const std::string &name, yyjson_val *params, yyjson_mut_doc *response);

} // namespace rpc
