// The verified content of a message as structs of types.hpp. SPECIFICATION.md, section 7.
// The functions for a message read only from the tree of a VerifiedMessage. The result of
// response.verify has only data that a verified signature covers. The result of
// authn_request.decode has a signed or an unsigned shape; only the signed shape has an
// identity field. metadata_description reads the metadata file of a peer
// (SPECIFICATION.md, section 9.8).
#pragma once

#include "checks.hpp"
#include "metadata.hpp"
#include "types.hpp"
#include "verify.hpp"

// The policy and the data of the content of one message: the profiles of the peers, the
// role of the local entity and the clock skew of the replay key.
struct ContentPolicy {
    const profiles::Selection &profiles;
    Role local_role = Role::SP;
    int64_t clock_skew_seconds = 0;
};

// The content of a verified Response. `checked` is the result of check_response: the
// subject of each assertion gives only the confirmation that passed the checks.
VerifiedResponse response_content(const VerifiedMessage &message,
                                  const std::vector<CheckedAssertion> &checked,
                                  const ContentPolicy &policy);

// The content of a verified AuthnRequest. `endpoint` is the assertion consumer service that
// check_authn_request selected.
DecodedAuthnRequest authn_request_content(const VerifiedMessage &message, const Endpoint &endpoint);

// The content of a verified LogoutRequest. Call check_logout before this function.
VerifiedLogoutRequest logout_request_content(const VerifiedMessage &message,
                                             const ContentPolicy &policy);

// The content of a verified LogoutResponse. Call check_logout before this function.
VerifiedLogoutResponse logout_response_content(const VerifiedMessage &message);

// The description of the metadata document of a peer, for the role of `peer.metadata`,
// with the names and the forms of the descriptor. The elements of md:Extensions that the
// descriptor has no type for are those whose names are in `extension_names`, at each
// level. It refuses nothing: a value that does not have its form is not in the result
// (SPECIFICATION.md, section 9.8).
MetadataDescription metadata_description(const PeerDocument &peer,
                                         const std::vector<ExtensionName> &extension_names);
