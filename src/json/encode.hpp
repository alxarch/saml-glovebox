// The response line of each method with its result, from the structs of types.hpp. `id` is
// the ID of the request as JSON text (json::Request). Each function throws the Refusal
// "internal_error" if the line cannot be written.
#pragma once

#include <string>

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
// metadata_description.hpp has the struct.
std::string encode_metadata_description(const std::string &id,
                                        const MetadataDescription &description);

} // namespace json
