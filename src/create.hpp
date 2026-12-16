// The methods that build an outgoing message. SPECIFICATION.md, section 8.
#pragma once

#include <cstdint>

#include "build.hpp"
#include "metadata.hpp"
#include "types.hpp"

// The data and the policy of one outgoing message: the profiles of the peers, the metadata
// of the peer, the local signing context and the settings for the response.
struct CreationContext {
    const profiles::Selection &profiles;
    MetadataPolicy metadata;
    SigningContext signing;
    ResponseSign response_signing = ResponseSign::BOTH;
    EncryptAssertions response_encryption = EncryptAssertions::IF_SUPPORTED;
    DataEncryption response_encryption_algorithm = DataEncryption::AES256_GCM;
    KeyTransportAlgorithm response_key_transport = KeyTransportAlgorithm::RSA_OAEP_MGF1P;
};

// authn_request.create: builds an AuthnRequest of the local entity for one identity
// provider, and encodes it for the binding.
EncodedMessage authn_request_create(const AuthnRequestCreateParams &params,
                                    const CreationContext &context);

// response.create: builds a Response of the local entity for one service provider, with
// zero or more assertions, signs it, encrypts the assertions if the settings say so, and
// encodes it for HTTP-POST.
EncodedMessage response_create(const ResponseCreateParams &params,
                               const CreationContext &context);

// logout_request.create and logout_response.create: build, sign and encode a logout
// message for a peer.
EncodedMessage logout_request_create(const LogoutRequestCreateParams &params,
                                     const CreationContext &context);
EncodedMessage logout_response_create(const LogoutResponseCreateParams &params,
                                      const CreationContext &context);

// metadata.self: the md:EntityDescriptor of the local entity, from its descriptor, with a
// validUntil and a signature of the root. SPECIFICATION.md, section 13.1.6. Throws
// method_not_found if the setting self_metadata.valid_for_seconds has no value, and an
// internal error with descriptor-CERT-03, descriptor-ISSUE-01 or descriptor-SELF-01.
SelfMetadata metadata_self();
