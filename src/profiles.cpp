#include "profiles.hpp"

#include <array>
#include <cstddef>

namespace profiles {

namespace {

// The number of enum values. Appending a Profile value without updating this constant
// stops the build.
constexpr std::size_t PROFILE_COUNT = 3;
static_assert(static_cast<std::size_t>(Profile::EIDAS) + 1 == PROFILE_COUNT,
              "add the new Profile value to PROFILE_COUNT");

constexpr std::array<std::string_view, PROFILE_COUNT> PROFILE_NAMES = {
    "web_sso",
    "saml2int",
    "eidas",
};

// A missing initializer is an empty string_view, not a null pointer.
constexpr bool names_are_complete() {
    for (std::string_view profile_name : PROFILE_NAMES) {
        if (profile_name.empty()) {
            return false;
        }
    }
    return true;
}
static_assert(names_are_complete(), "every Profile value needs a name");

// A duplicate name would make from_text select one of two profiles silently.
constexpr bool names_are_unique() {
    for (std::size_t i = 0; i < PROFILE_NAMES.size(); i++) {
        for (std::size_t j = i + 1; j < PROFILE_NAMES.size(); j++) {
            if (PROFILE_NAMES[i] == PROFILE_NAMES[j]) {
                return false;
            }
        }
    }
    return true;
}
static_assert(names_are_unique(), "profile names must be unique");

} // namespace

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

} // namespace profiles
