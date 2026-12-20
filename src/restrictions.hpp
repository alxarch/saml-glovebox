// The restrictions of the settings: rules of the deployment in addition to the base rules
// and to the profile of a peer. SPECIFICATION.md, section 10.5.
//
// A restriction only makes a list of permitted algorithms shorter. A message must obey the
// base lists (algorithms.hpp), the lists of the profile of the peer (profiles.hpp) and the
// restrictions of the peer. The caller never selects a restriction.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "algorithms.hpp"
#include "profiles/profiles.hpp"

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

// The restrictions of the incoming messages of one peer. An absent list does not restrict;
// a list is never empty.
struct Restrictions {
    std::optional<std::vector<SignatureMethod>> signature_algorithms;
    std::optional<std::vector<DigestMethod>> digest_algorithms;
    std::optional<std::vector<EncryptionMethod>> encryption_algorithms;
    std::optional<std::vector<KeyEncryption>> key_transport_algorithms;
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

// The name of the first list of `restrictions` with no algorithm that `profile` permits, for
// example "signature_algorithms". Nothing if each list has one. With such a list, no message
// of the peer could be accepted.
std::optional<std::string_view> list_that_excludes_profile(const Restrictions &restrictions,
                                                           profiles::Profile profile);
