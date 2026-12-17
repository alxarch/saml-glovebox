// The methods of the interface that verify a message, process.describe and metadata.describe.
// Each one takes its parameters as a struct and gives its result as a struct (types.hpp).
// create.hpp has the methods that build a message. dispatch.cpp calls the methods for the
// JSON-RPC requests.
#pragma once

#include <string>
#include <vector>

#include "types.hpp"

// process.describe: the version, the limits and the local entity. It gives no private key and
// no path of a key.
ProcessInfo process_info();

// The names of the methods that the executable has for the role of the local entity.
std::vector<std::string> method_names();

// True if the process has the method metadata.sign.
bool self_metadata_enabled();

// response.verify: verifies and decrypts a Response that came to an assertion consumer
// service of the local entity, does the SAML checks, and gives the verified content.
VerifiedResponse response_verify(const ResponseVerifyParams &params);

// authn_request.decode: an AuthnRequest that came in the query string of a URL or in a form.
DecodedAuthnRequest authn_request_decode(const AuthnRequestDecodeParams &params);

// logout_request.verify: a LogoutRequest of a peer, from a URL or a form.
VerifiedLogoutRequest logout_request_verify(const LogoutRequestVerifyParams &params);

// logout_response.verify: the LogoutResponse of a peer to a logout request of the caller.
VerifiedLogoutResponse logout_response_verify(const LogoutResponseVerifyParams &params);

// metadata.describe: the facts of the metadata file of a peer that the verification does
// not return, for the role `params.role`. Throws the Refusal "metadata" if the directory has
// no file that can be used, or if the file does not have the role. SPECIFICATION.md,
// section 9.8.
MetadataDescription metadata_describe(const MetadataDescribeParams &params);
