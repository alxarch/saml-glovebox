#include "restrictions.hpp"

#include <algorithm>

const std::vector<KeyEncryption> ALL_KEY_ENCRYPTIONS = {
    KeyEncryption::RSA_OAEP_MGF1P,
    KeyEncryption::RSA_OAEP,
    KeyEncryption::RSA_1_5,
    KeyEncryption::ECDH_ES,
};

std::string_view key_encryption_word(KeyEncryption value) {
    // The compiler stops if a value has no `case` here.
    switch (value) {
    case KeyEncryption::RSA_OAEP_MGF1P:
        return "rsa-oaep-mgf1p";
    case KeyEncryption::RSA_OAEP:
        return "rsa-oaep";
    case KeyEncryption::RSA_1_5:
        return "rsa-1_5";
    case KeyEncryption::ECDH_ES:
        return "ecdh-es";
    }
    return "";
}

std::optional<KeyEncryption> key_encryption_from_word(std::string_view word) {
    for (KeyEncryption value : ALL_KEY_ENCRYPTIONS) {
        if (word == key_encryption_word(value)) {
            return value;
        }
    }
    return std::nullopt;
}

const std::vector<RequiredProperty> ALL_REQUIRED_PROPERTIES = {
    RequiredProperty::ENCRYPTED_ASSERTIONS,
    RequiredProperty::SOLICITED_RESPONSES,
    RequiredProperty::SIGNED_AUTHN_REQUESTS,
};

std::string_view required_property_word(RequiredProperty value) {
    // The compiler stops if a value has no `case` here.
    switch (value) {
    case RequiredProperty::ENCRYPTED_ASSERTIONS:
        return "encrypted_assertions";
    case RequiredProperty::SOLICITED_RESPONSES:
        return "solicited_responses";
    case RequiredProperty::SIGNED_AUTHN_REQUESTS:
        return "signed_authn_requests";
    }
    return "";
}

std::optional<RequiredProperty> required_property_from_word(std::string_view word) {
    for (RequiredProperty value : ALL_REQUIRED_PROPERTIES) {
        if (word == required_property_word(value)) {
            return value;
        }
    }
    return std::nullopt;
}

static KeyEncryption key_encryption_of_transport(KeyTransportMethod method) {
    switch (method) {
    case KeyTransportMethod::RSA_OAEP_MGF1P:
        return KeyEncryption::RSA_OAEP_MGF1P;
    case KeyTransportMethod::RSA_OAEP:
        return KeyEncryption::RSA_OAEP;
    case KeyTransportMethod::RSA_1_5:
        return KeyEncryption::RSA_1_5;
    }
    return KeyEncryption::RSA_1_5;
}

const Restrictions &restrictions_for_peer(const RestrictionSelection &selection,
                                          const std::string &entity_id) {
    auto peer = selection.peers.find(entity_id);
    if (peer != selection.peers.end()) {
        return peer->second;
    }
    return selection.default_restrictions;
}

bool restrictions_permit_signature(const Restrictions &restrictions, SignatureMethod method) {
    return !restrictions.signature_algorithms.has_value() ||
           std::ranges::contains(restrictions.signature_algorithms.value(), method);
}

bool restrictions_permit_digest(const Restrictions &restrictions, DigestMethod method) {
    return !restrictions.digest_algorithms.has_value() ||
           std::ranges::contains(restrictions.digest_algorithms.value(), method);
}

bool restrictions_permit_encryption(const Restrictions &restrictions, EncryptionMethod method) {
    return !restrictions.encryption_algorithms.has_value() ||
           std::ranges::contains(restrictions.encryption_algorithms.value(), method);
}

static bool permits_key_encryption(const Restrictions &restrictions, KeyEncryption value) {
    return !restrictions.key_transport_algorithms.has_value() ||
           std::ranges::contains(restrictions.key_transport_algorithms.value(), value);
}

bool restrictions_permit_key_transport(const Restrictions &restrictions,
                                       KeyTransportMethod method) {
    return permits_key_encryption(restrictions, key_encryption_of_transport(method));
}

bool restrictions_permit_key_agreement(const Restrictions &restrictions) {
    return permits_key_encryption(restrictions, KeyEncryption::ECDH_ES);
}

bool restrictions_require(const Restrictions &restrictions, RequiredProperty property) {
    return std::ranges::contains(restrictions.require, property);
}

static bool needs_root_signature(SignaturePolicy policy) {
    return policy == SignaturePolicy::RESPONSE || policy == SignaturePolicy::BOTH;
}

static bool needs_assertion_signatures(SignaturePolicy policy) {
    return policy == SignaturePolicy::ASSERTIONS || policy == SignaturePolicy::BOTH;
}

SignaturePolicy joined_signature_policy(SignaturePolicy first, SignaturePolicy second) {
    const bool root = needs_root_signature(first) || needs_root_signature(second);
    const bool assertions = needs_assertion_signatures(first) || needs_assertion_signatures(second);
    if (root && assertions) {
        return SignaturePolicy::BOTH;
    }
    if (root) {
        return SignaturePolicy::RESPONSE;
    }
    if (assertions) {
        return SignaturePolicy::ASSERTIONS;
    }
    if (first == SignaturePolicy::OPTIONAL) {
        return second;
    }
    return first;
}

SignaturePolicy restricted_signature_policy(const Restrictions &restrictions,
                                            const xml::Name &root_name, SignaturePolicy policy) {
    if (root_name == xml::SAMLP.Response && restrictions.signature_policy.has_value()) {
        return joined_signature_policy(policy, restrictions.signature_policy.value());
    }
    if (root_name == xml::SAMLP.AuthnRequest &&
        restrictions_require(restrictions, RequiredProperty::SIGNED_AUTHN_REQUESTS)) {
        return joined_signature_policy(policy, SignaturePolicy::RESPONSE);
    }
    return policy;
}

static Mode mode_of_property(RequiredProperty property) {
    switch (property) {
    case RequiredProperty::ENCRYPTED_ASSERTIONS:
    case RequiredProperty::SOLICITED_RESPONSES:
        return Mode::SP;
    case RequiredProperty::SIGNED_AUTHN_REQUESTS:
        return Mode::IDP;
    }
    return Mode::SP;
}

std::optional<std::string_view> rule_of_another_mode(const Restrictions &restrictions, Mode mode) {
    if (mode != Mode::SP && restrictions.signature_policy.has_value()) {
        return "signature_policy";
    }
    for (RequiredProperty property : restrictions.require) {
        if (mode_of_property(property) != mode) {
            return required_property_word(property);
        }
    }
    return std::nullopt;
}

// True if the two sets of rules permit the data algorithm.
static bool shares_encryption(const Restrictions &restrictions, profiles::Profile profile,
                              EncryptionMethod method) {
    return restrictions_permit_encryption(restrictions, method) &&
           profiles::permits_encryption_method(profile, method);
}

// True if the two sets of rules permit one key transport or the key agreement together, with a
// data algorithm. The RSA-OAEP form of eIDAS and ECDH-ES are permitted only with AES-GCM of
// 128 or 256 bits (decrypt.cpp).
static bool shares_key_encryption(const Restrictions &restrictions, profiles::Profile profile) {
    const bool eidas_content =
        shares_encryption(restrictions, profile, EncryptionMethod::AES128_GCM) ||
        shares_encryption(restrictions, profile, EncryptionMethod::AES256_GCM);
    for (KeyTransportMethod method : {KeyTransportMethod::RSA_OAEP_MGF1P,
                                      KeyTransportMethod::RSA_OAEP, KeyTransportMethod::RSA_1_5}) {
        if (restrictions_permit_key_transport(restrictions, method) &&
            profiles::permits_key_transport(profile, method) &&
            (method != KeyTransportMethod::RSA_OAEP || eidas_content)) {
            return true;
        }
    }
    return eidas_content && restrictions_permit_key_agreement(restrictions) &&
           profiles::permits_key_agreement(profile);
}

std::optional<std::string_view> list_that_excludes_profile(const Restrictions &restrictions,
                                                           profiles::Profile profile) {
    bool signature = false;
    for (SignatureMethod method : ALL_SIGNATURE_METHODS) {
        signature = signature || (restrictions_permit_signature(restrictions, method) &&
                                  profiles::permits_signature_method(profile, method));
    }
    if (!signature) {
        return "signature_algorithms";
    }
    bool digest = false;
    for (DigestMethod method : ALL_DIGEST_METHODS) {
        digest = digest || (restrictions_permit_digest(restrictions, method) &&
                            profiles::permits_digest(profile, method));
    }
    if (!digest) {
        return "digest_algorithms";
    }
    bool encryption = false;
    for (EncryptionMethod method : ALL_ENCRYPTION_METHODS) {
        encryption = encryption || shares_encryption(restrictions, profile, method);
    }
    if (!encryption) {
        return "encryption_algorithms";
    }
    if (!shares_key_encryption(restrictions, profile)) {
        return "key_transport_algorithms";
    }
    return std::nullopt;
}
