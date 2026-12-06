// The parameters of each method as a struct of types.hpp, from the JSON object `params` of
// a request (nullptr for a request with no parameters). Each function throws the Refusal
// "invalid_params" for a parameter that the method does not have, a value of a wrong type
// or out of its limits, and a missing parameter.
#pragma once

#include <yyjson.h>

#include "../types.hpp"

namespace json {

ResponseVerifyParams decode_response_verify_params(yyjson_val *params);
AuthnRequestDecodeParams decode_authn_request_decode_params(yyjson_val *params);
LogoutRequestVerifyParams decode_logout_request_verify_params(yyjson_val *params);
LogoutResponseVerifyParams decode_logout_response_verify_params(yyjson_val *params);

AuthnRequestCreateParams decode_authn_request_create_params(yyjson_val *params);
ResponseCreateParams decode_response_create_params(yyjson_val *params);
LogoutRequestCreateParams decode_logout_request_create_params(yyjson_val *params);
LogoutResponseCreateParams decode_logout_response_create_params(yyjson_val *params);

MetadataDescribeParams decode_metadata_describe_params(yyjson_val *params);

// For a method with no parameters: refuses each parameter.
void decode_no_params(yyjson_val *params);

} // namespace json
