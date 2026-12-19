#include "profiles.hpp"

#include <array>
#include <cstddef>

namespace profiles {

// The number of enum values. Appending a Profile value without updating this constant
// stops the build.
static constexpr size_t PROFILE_COUNT = 3;
static_assert(static_cast<size_t>(Profile::EIDAS) + 1 == PROFILE_COUNT,
              "add the new Profile value to PROFILE_COUNT");

static constexpr std::array<std::string_view, PROFILE_COUNT> PROFILE_NAMES = {
    "web_sso",
    "saml2int",
    "eidas",
};

// A missing initializer is an empty string_view, not a null pointer.
static constexpr bool names_are_complete() {
    for (std::string_view profile_name : PROFILE_NAMES) {
        if (profile_name.empty()) {
            return false;
        }
    }
    return true;
}
static_assert(names_are_complete(), "every Profile value needs a name");

// A duplicate name would make from_text select one of two profiles silently.
static constexpr bool names_are_unique() {
    for (size_t i = 0; i < PROFILE_NAMES.size(); i++) {
        for (size_t j = i + 1; j < PROFILE_NAMES.size(); j++) {
            if (PROFILE_NAMES[i] == PROFILE_NAMES[j]) {
                return false;
            }
        }
    }
    return true;
}
static_assert(names_are_unique(), "profile names must be unique");

std::string_view name(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
        return "web_sso";
    case Profile::SAML2INT:
        return "saml2int";
    case Profile::EIDAS:
        return "eidas";
    }
    return "";
}

std::span<const std::string_view> names() {
    return PROFILE_NAMES;
}

std::string names_text() {
    std::string text;
    for (std::string_view profile_name : PROFILE_NAMES) {
        if (!text.empty()) {
            text += ", ";
        }
        text += profile_name;
    }
    return text;
}

std::optional<Profile> from_text(std::string_view text) {
    if (text == "web_sso") {
        return Profile::WEB_SSO;
    }
    if (text == "saml2int") {
        return Profile::SAML2INT;
    }
    if (text == "eidas") {
        return Profile::EIDAS;
    }
    return std::nullopt;
}

const Profile &for_peer(const Selection &selection, const std::string &entity_id) {
    auto peer = selection.peers.find(entity_id);
    if (peer != selection.peers.end()) {
        return peer->second;
    }
    return selection.default_profile;
}

// The longest entity ID of saml2int. saml2int SDP-G04.
static constexpr size_t MAX_SAML2INT_ENTITY_ID_BYTES = 256;

// An absolute URI of MAX_SAML2INT_ENTITY_ID_BYTES at most: a scheme and ":".
static bool absolute_uri(std::string_view text) {
    if (text.empty() || text.size() > MAX_SAML2INT_ENTITY_ID_BYTES) {
        return false;
    }
    size_t colon = text.find(':');
    if (colon == std::string_view::npos || colon == 0) {
        return false;
    }
    for (size_t i = 0; i < colon; i++) {
        char character = text[i];
        bool letter =
            (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
        bool digit = character >= '0' && character <= '9';
        bool scheme = character == '+' || character == '-' || character == '.';
        if ((i == 0 && !letter) || (!letter && !digit && !scheme)) {
            return false;
        }
    }
    return true;
}

bool permits_entity_id(Profile profile, std::string_view entity_id) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
        return absolute_uri(entity_id);
    case Profile::EIDAS:
        return entity_id.starts_with("https://");
    }
    return false;
}

bool permits_signature_method(Profile profile, SignatureMethod method) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
        return method == SignatureMethod::RSA_SHA256 || method == SignatureMethod::ECDSA_SHA256;
    case Profile::EIDAS:
        switch (method) {
        case SignatureMethod::RSA_PSS_SHA256:
        case SignatureMethod::RSA_PSS_SHA384:
        case SignatureMethod::RSA_PSS_SHA512:
        case SignatureMethod::ECDSA_SHA256:
        case SignatureMethod::ECDSA_SHA384:
        case SignatureMethod::ECDSA_SHA512:
            return true;
        case SignatureMethod::RSA_SHA1:
        case SignatureMethod::RSA_SHA224:
        case SignatureMethod::RSA_SHA256:
        case SignatureMethod::RSA_SHA384:
        case SignatureMethod::RSA_SHA512:
        case SignatureMethod::ECDSA_SHA1:
        case SignatureMethod::ECDSA_SHA224:
            return false;
        }
        return false;
    }
    return false;
}

bool permits_digest(Profile profile, DigestMethod method) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
        return method == DigestMethod::SHA256;
    case Profile::EIDAS:
        switch (method) {
        case DigestMethod::SHA256:
        case DigestMethod::SHA384:
        case DigestMethod::SHA512:
            return true;
        case DigestMethod::SHA1:
        case DigestMethod::SHA224:
            return false;
        }
        return false;
    }
    return false;
}

bool permits_encryption_method(Profile profile, EncryptionMethod method) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
    case Profile::EIDAS:
        return method == EncryptionMethod::AES128_GCM || method == EncryptionMethod::AES256_GCM;
    }
    return false;
}

bool permits_key_transport(Profile profile, KeyTransportMethod method) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
        return method == KeyTransportMethod::RSA_OAEP_MGF1P ||
               method == KeyTransportMethod::RSA_OAEP;
    case Profile::EIDAS:
        return method == KeyTransportMethod::RSA_OAEP;
    }
    return false;
}

bool permits_key_agreement(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
        return false;
    case Profile::EIDAS:
        return true;
    }
    return false;
}

static bool has_short_hash(SignatureMethod method) {
    switch (method) {
    case SignatureMethod::RSA_SHA1:
    case SignatureMethod::RSA_SHA224:
    case SignatureMethod::ECDSA_SHA1:
    case SignatureMethod::ECDSA_SHA224:
        return true;
    case SignatureMethod::RSA_SHA256:
    case SignatureMethod::RSA_SHA384:
    case SignatureMethod::RSA_SHA512:
    case SignatureMethod::RSA_PSS_SHA256:
    case SignatureMethod::RSA_PSS_SHA384:
    case SignatureMethod::RSA_PSS_SHA512:
    case SignatureMethod::ECDSA_SHA256:
    case SignatureMethod::ECDSA_SHA384:
    case SignatureMethod::ECDSA_SHA512:
        return false;
    }
    return true;
}

bool permits_metadata_signature(Profile profile, SignatureMethod method, DigestMethod digest) {
    switch (profile) {
    case Profile::WEB_SSO:
        return true;
    case Profile::SAML2INT:
    case Profile::EIDAS:
        return !has_short_hash(method) && digest != DigestMethod::SHA1 &&
               digest != DigestMethod::SHA224;
    }
    return false;
}

std::optional<ErrorRule> algorithm_rule(Profile profile) {
    switch (profile) {
    case Profile::WEB_SSO:
        return std::nullopt;
    case Profile::SAML2INT:
        return ErrorRule::SAML2INT_SDP_ALG01;
    case Profile::EIDAS:
        return ErrorRule::EIDAS_ALG_01;
    }
    return std::nullopt;
}

} // namespace profiles
