// The restrictions of the settings: rules of the deployment in addition to the base rules
// and to the profile of a peer. SPECIFICATION.md, section 10.5.
//
// A restriction only makes the rules for a message stricter: a shorter list of permitted
// algorithms, or one more rule for a message. A message must obey the base rules, the profile
// of the peer (profiles.hpp) and the restrictions of the peer. The caller never selects a
// restriction.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "algorithms.hpp"
#include "mode.hpp"
#include "profiles/profiles.hpp"
#include "words.hpp"
#include "xml/names.hpp"

// How an encrypted element can carry its content key: an RSA key transport, or an ECDH-ES
// key agreement with an AES key wrap.
enum class KeyEncryption : uint8_t {
    RSA_OAEP_MGF1P,
    RSA_OAEP,
    RSA_1_5,
    ECDH_ES,
};

// Each key encryption, for a loop.
extern const std::vector<KeyEncryption> ALL_KEY_ENCRYPTIONS;

// The word of a key encryption in the settings: "rsa-oaep-mgf1p", "rsa-oaep", "rsa-1_5" or
// "ecdh-es".
std::string_view key_encryption_word(KeyEncryption value);

// The key encryption of a word of the settings, or nothing.
std::optional<KeyEncryption> key_encryption_from_word(std::string_view word);

// A property that each message of a peer must have: a word of the list `require`.
enum class RequiredProperty : uint8_t {
    // The sp mode: each assertion of a response is in an encrypted assertion.
    ENCRYPTED_ASSERTIONS,
    // The sp mode: each response answers a request, also when checks.allow_unsolicited is true.
    SOLICITED_RESPONSES,
    // The idp mode: each AuthnRequest is signed, also when the metadata of the peer and the
    // descriptor do not say it.
    SIGNED_AUTHN_REQUESTS,
};

// Each required property, for a loop.
extern const std::vector<RequiredProperty> ALL_REQUIRED_PROPERTIES;

// The word of a required property in the settings: "encrypted_assertions",
// "solicited_responses" or "signed_authn_requests".
std::string_view required_property_word(RequiredProperty value);

// The required property of a word of the settings, or nothing.
std::optional<RequiredProperty> required_property_from_word(std::string_view word);

// The restrictions of the incoming messages of one peer. An absent list and an absent rule do
// not restrict; a list of algorithms is never empty.
struct Restrictions {
    std::optional<std::vector<SignatureMethod>> signature_algorithms;
    std::optional<std::vector<DigestMethod>> digest_algorithms;
    std::optional<std::vector<EncryptionMethod>> encryption_algorithms;
    std::optional<std::vector<KeyEncryption>> key_transport_algorithms;
    // The sp mode: the signature policy of a response, RESPONSE, ASSERTIONS or BOTH, in addition
    // to the policy of the descriptor and of verification.signature_policy.
    std::optional<SignaturePolicy> signature_policy;
    // The properties that a message must have. Empty if the settings have no such list.
    std::vector<RequiredProperty> require;
};

// The default restrictions and those of each peer entity ID. An exact entity ID only.
struct RestrictionSelection {
    Restrictions default_restrictions;
    std::map<std::string, Restrictions> peers;
};

// The restrictions of a peer: the entry of the map, or the default. An entry replaces all of
// the default: no list of the default applies to a peer that has an entry.
const Restrictions &restrictions_for_peer(const RestrictionSelection &selection,
                                          const std::string &entity_id);

// True if the restrictions permit the algorithm. The base lists and the profile are separate
// checks.
bool restrictions_permit_signature(const Restrictions &restrictions, SignatureMethod method);
bool restrictions_permit_digest(const Restrictions &restrictions, DigestMethod method);
bool restrictions_permit_encryption(const Restrictions &restrictions, EncryptionMethod method);
bool restrictions_permit_key_transport(const Restrictions &restrictions, KeyTransportMethod method);
bool restrictions_permit_key_agreement(const Restrictions &restrictions);

// True if the restrictions have the property in the list `require`.
bool restrictions_require(const Restrictions &restrictions, RequiredProperty property);

// The policy that needs each signature that one of the two policies needs.
SignaturePolicy joined_signature_policy(SignaturePolicy first, SignaturePolicy second);

// The policy of a message with the root `root_name`: `policy`, with the restrictions added.
SignaturePolicy restricted_signature_policy(const Restrictions &restrictions,
                                            const xml::Name &root_name, SignaturePolicy policy);

// The name of the first rule of `restrictions` that does nothing in `mode`, for example
// "signed_authn_requests" in the sp mode. Nothing if there is none.
std::optional<std::string_view> rule_of_another_mode(const Restrictions &restrictions, Mode mode);

// The name of the first list of `restrictions` with no algorithm that `profile` permits, for
// example "signature_algorithms". Nothing if each list has one. With such a list, no message
// of the peer could be accepted.
std::optional<std::string_view> list_that_excludes_profile(const Restrictions &restrictions,
                                                           profiles::Profile profile);
