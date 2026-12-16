// The rules that a profile enforces. One function for each rule, and one file for the
// profile-related changes: a new rule is one function here, and a new profile must add a
// case to every switch.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "../algorithms.hpp"
#include "../types.hpp"
#include "../words.hpp"
#include "../xml/xml.hpp"
#include "profiles.hpp"

struct Settings;

namespace profiles {

// True if this version enforces the rules of the profile. A profile that this version does
// not implement refuses the start: a profile must never be a silent no-op.
bool is_implemented(Profile profile);

// The stable rule IDs of a profile, for process.info and the proof tests. The list is empty
// for a profile that this version does not implement.
std::vector<std::string> rule_ids(Profile profile);

// True if a LogoutRequest of this profile needs at least one SessionIndex when the
// requester has `requester_role`. SAML Web SSO/SLO 4.4.4.1: a session participant (SP)
// MUST name the session; a session authority (IdP) MAY omit it to terminate all sessions.
bool logout_needs_session_index(Profile profile, Role requester_role);

// The permitted algorithms of an incoming message. The base lists are already checked;
// these are the stricter profile lists.
bool permits_signature_method(Profile profile, SignatureMethod method);
bool permits_digest(Profile profile, DigestMethod method);
bool permits_encryption_method(Profile profile, EncryptionMethod method);
bool permits_key_transport(Profile profile, KeyTransportMethod method);
bool permits_key_agreement(Profile profile);

// The rule ID of an algorithm that a profile does not permit. The caller puts it in the
// signature error.
std::string algorithm_rule(Profile profile);

// Start-time rules of the local entity. Throws StartError.
void check_start(const Settings &settings, const RoleDescriptor &entity);

// The start rules of `profile` that need the local entity and no setting: the rules of its
// keys, its certificates and its role descriptor. has_key of each certificate tells which
// certificates have a private key. check_start applies them too; `saml-glovebox metadata sign`
// applies them for each profile of conforms_to. Throws StartError.
void check_local_entity(Profile profile, const RoleDescriptor &entity);

// The metadata file of one peer: its profile, root, role descriptor, entity ID and path.
struct PeerMetadataInput {
    Profile profile;
    xml::Node root;
    const RoleDescriptor &role;
    const std::string &entity;
    const std::string &path;
};

// Rules of one metadata file of a peer. `root` is the md:EntityDescriptor. Throws
// metadata_error.
void check_peer_metadata(const PeerMetadataInput &input);

// Rules of an incoming verified message. Throws condition_error.
void check_response(Profile profile, const VerifiedMessage &message,
                    const Requirement &requirement);

// The `require.authn_context` of a success response. The profile decides if the member is
// necessary, which classes it permits, and the rule ID. `web_sso` has no rule ID. Throws
// condition_error or invalid_params.
void check_authn_context(Profile profile, const VerifiedMessage &message,
                         const Requirement &requirement);

// The `require.required_attributes` of a success response: each named attribute must be in
// an assertion. `eidas` sets the rule ID; the other profiles have none.
void check_required_attributes(Profile profile, const VerifiedMessage &message,
                               const Requirement &requirement);

// Rules of an outgoing message of the profile of the peer. `destination_binding` is the
// binding of the endpoint that the create method selected. Throws invalid_params.
void check_authn_request_create(const AuthnRequestCreateParams &params, Profile profile,
                                Binding destination_binding, const RoleDescriptor &local_entity);
void check_response_create(const ResponseCreateParams &params, Profile profile,
                           const RoleDescriptor &local_entity);
// `request` is true for logout_request.create and false for logout_response.create.
// The kind of logout message that a create method makes.
enum class LogoutMessageKind : std::uint8_t {
    REQUEST,
    RESPONSE,
};

inline constexpr LogoutMessageKind LOGOUT_REQUEST = LogoutMessageKind::REQUEST;
inline constexpr LogoutMessageKind LOGOUT_RESPONSE = LogoutMessageKind::RESPONSE;

void check_logout_create(Profile profile, Binding binding, LogoutMessageKind kind);

} // namespace profiles
