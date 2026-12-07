// The parameters of each method as a struct of types.hpp, from the JSON object `params` of
// a request line that json::read_request checked. A request with no `params` has no
// parameters. Each function throws the Refusal
// "invalid_params" for a parameter that the method does not have, a value of a wrong type
// or out of its limits, and a missing parameter.
#pragma once

#include <string>

#include "../types.hpp"

namespace json {

ResponseVerifyParams decode_response_verify_params(const std::string &line);
AuthnRequestDecodeParams decode_authn_request_decode_params(const std::string &line);
LogoutRequestVerifyParams decode_logout_request_verify_params(const std::string &line);
LogoutResponseVerifyParams decode_logout_response_verify_params(const std::string &line);

AuthnRequestCreateParams decode_authn_request_create_params(const std::string &line);
ResponseCreateParams decode_response_create_params(const std::string &line);
LogoutRequestCreateParams decode_logout_request_create_params(const std::string &line);
LogoutResponseCreateParams decode_logout_response_create_params(const std::string &line);

MetadataDescribeParams decode_metadata_describe_params(const std::string &line);

// For a method with no parameters: refuses each parameter.
void decode_no_params(const std::string &line);

} // namespace json
