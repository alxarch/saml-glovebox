// The methods that build an outgoing message. SPECIFICATION.md, section 8.
#pragma once

#include "types.hpp"

// authn_request.create: builds an AuthnRequest of the local entity for one identity
// provider, and encodes it for the binding.
EncodedMessage authn_request_create(const AuthnRequestCreateParams &params);

// response.create: builds a Response of the local entity for one service provider, with
// zero or more assertions, signs it, encrypts the assertions if the settings say so, and
// encodes it for HTTP-POST.
EncodedMessage response_create(const ResponseCreateParams &params);

// logout_request.create and logout_response.create: build, sign and encode a logout
// message for a peer.
EncodedMessage logout_request_create(const LogoutRequestCreateParams &params);
EncodedMessage logout_response_create(const LogoutResponseCreateParams &params);
