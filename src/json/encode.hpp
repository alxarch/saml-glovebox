// The JSON of the result of each method, from the structs of types.hpp. The values are
// made in `doc`, the document of the response.
#pragma once

#include <yyjson.h>

#include "../types.hpp"

namespace json {

yyjson_mut_val *encode_verified_response(yyjson_mut_doc *doc, const VerifiedResponse &response);
yyjson_mut_val *encode_decoded_authn_request(yyjson_mut_doc *doc,
                                             const DecodedAuthnRequest &request);
yyjson_mut_val *encode_verified_logout_request(yyjson_mut_doc *doc,
                                               const VerifiedLogoutRequest &logout);
yyjson_mut_val *encode_verified_logout_response(yyjson_mut_doc *doc,
                                                const VerifiedLogoutResponse &logout);
yyjson_mut_val *encode_encoded_message(yyjson_mut_doc *doc, const EncodedMessage &message);
yyjson_mut_val *encode_process_info(yyjson_mut_doc *doc, const ProcessInfo &info);
yyjson_mut_val *encode_self_metadata(yyjson_mut_doc *doc, const SelfMetadata &metadata);
// The shape `MetadataUse`: the metadata file that the process used.
yyjson_mut_val *encode_metadata_use(yyjson_mut_doc *doc, const MetadataInfo &metadata);
yyjson_mut_val *encode_metadata_description(yyjson_mut_doc *doc,
                                            const MetadataDescription &description);

} // namespace json
