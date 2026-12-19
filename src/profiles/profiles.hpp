// The interoperability profiles of the process. SPECIFICATION.md, section 13.3.
//
// A profile is a bare enum: the process always runs under exactly one value, and every
// rule switches on it. If a profile later needs parameters, replace this enum with a
// tagged struct and keep the function names.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "../algorithms.hpp"
#include "../words.hpp"

namespace profiles {

// The profiles that the settings can name.
enum class Profile : uint8_t {
    WEB_SSO,  // SAML V2.0 Web Browser SSO and logout, the base profile.
    SAML2INT, // Kantara saml2int 2.0.
    EIDAS,    // eIDAS 1.4.1.
};

inline constexpr Profile WEB_SSO = Profile::WEB_SSO;
inline constexpr Profile SAML2INT = Profile::SAML2INT;
inline constexpr Profile EIDAS = Profile::EIDAS;

// The name of a profile in the settings and in process.describe: "web_sso", "saml2int" or
// "eidas".
std::string_view name(Profile profile);

// The names of every profile, in the order of the settings schema.
std::span<const std::string_view> names();

// The names as one text for an error: "web_sso, saml2int, eidas".
std::string names_text();

// The profile of a word, or nothing if the text is not a profile name.
std::optional<Profile> from_text(std::string_view text);

// The default profile and the profile of each peer entity ID. An exact entity ID only.
struct Selection {
    Profile default_profile = Profile::WEB_SSO;
    std::map<std::string, Profile> peers;
};

// The profile of a peer: the entry of the map, or the default profile. There is always a
// profile: the selection cannot be empty.
const Profile &for_peer(const Selection &selection, const std::string &entity_id);

// True if the profile permits the entity ID of the local entity: saml2int-SDP-G04 and
// eidas-MD-04.
bool permits_entity_id(Profile profile, std::string_view entity_id);

// The algorithms that the profile permits in an incoming message and in a descriptor. The base
// lists are already checked; these are the stricter profile lists.
bool permits_signature_method(Profile profile, SignatureMethod method);
bool permits_digest(Profile profile, DigestMethod method);
bool permits_encryption_method(Profile profile, EncryptionMethod method);
bool permits_key_transport(Profile profile, KeyTransportMethod method);
bool permits_key_agreement(Profile profile);

// The permitted algorithms of the signature of a metadata file of a peer with the profile. The
// signer of the metadata can be a federation, which the profile does not bind, so the lists
// of a message do not apply. A strict profile still refuses SHA-1 and SHA-224: the metadata
// has the keys that each other rule of the profile trusts.
bool permits_metadata_signature(Profile profile, SignatureMethod method, DigestMethod digest);

// The rule ID of an algorithm that a profile does not permit. The caller puts it in the
// signature error.
std::optional<ErrorRule> algorithm_rule(Profile profile);

} // namespace profiles
