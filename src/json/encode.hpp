// The response line of each method with its result, from the structs of types.hpp. `id` is
// the ID of the request as JSON text (json::Request). Each function throws the Refusal
// "internal_error" if the line cannot be written.
#pragma once

#include <string>

#include <yyjson.h>

#include "../types.hpp"

namespace json {

std::string encode_verified_response(const std::string &id, const VerifiedResponse &response);
std::string encode_decoded_authn_request(const std::string &id, const DecodedAuthnRequest &request);
std::string encode_verified_logout_request(const std::string &id,
                                           const VerifiedLogoutRequest &logout);
std::string encode_verified_logout_response(const std::string &id,
                                            const VerifiedLogoutResponse &logout);
std::string encode_encoded_message(const std::string &id, const EncodedMessage &message);
std::string encode_process_info(const std::string &id, const ProcessInfo &info);
std::string encode_self_metadata(const std::string &id, const SelfMetadata &metadata);
// The response line with the JSON value `result`, made in `doc`.
std::string encode_result_value(const std::string &id, yyjson_mut_doc *doc, yyjson_mut_val *result);
// The shape `MetadataUse`: the metadata file that the process used.
yyjson_mut_val *encode_metadata_use(yyjson_mut_doc *doc, const MetadataInfo &metadata);
std::string encode_metadata_description(const std::string &id,
                                        const MetadataDescription &description);

} // namespace json
