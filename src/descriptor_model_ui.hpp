// The information for a user interface, the discovery hints and eIDAS. A part of
// descriptor_model.hpp: the rules of the model are there.
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "descriptor_model_texts.hpp"
#include "items.hpp"
#include "words.hpp"


// ---- Information for a user interface and for discovery ----

// The URL of a logo: an http or https URL, or a data URL of a PNG, JPEG, GIF or WebP image,
// 1 to 65536 characters.
struct LogoUrl {
    std::string text;
    bool operator==(const LogoUrl &other) const = default;
};

// The width or the height of a logo: 1 to 100000 pixels.
struct Pixels {
    int64_t number = 0;
    bool operator==(const Pixels &other) const = default;
};

// mdui:Logo.
struct Logo {
    LogoUrl url;
    Pixels width_pixels;
    Pixels height_pixels;
    std::optional<Lang> lang;
    bool operator==(const Logo &other) const = default;
};

// A keyword of mdui:Keywords: 1 to 256 characters, parts with no white space and no '+',
// with one space between two parts. The XML has '+' in place of each space.
struct Keyword {
    std::string text;
    bool operator==(const Keyword &other) const = default;
};

// The keywords of one language: 1 to 64, with no two equal (descriptor_checks.cpp).
using KeywordTexts = Items<Keyword, 1, 64>;

// mdui:Keywords.
struct Keywords {
    Lang lang;
    KeywordTexts words;
    bool operator==(const Keywords &other) const = default;
};

// The mdui:Keywords elements: 1 to 32.
using KeywordLists = Items<Keywords, 1, 32>;

// The mdui:Logo elements: 1 to 16.
using Logos = Items<Logo, 1, 16>;

// mdui:UIInfo. One list at least is there.
struct UiInfo {
    std::optional<LocalizedTexts> display_names;
    std::optional<LocalizedTexts> descriptions;
    std::optional<KeywordLists> keywords;
    std::optional<LocalizedUrls> information_urls;
    std::optional<LocalizedUrls> privacy_statement_urls;
    std::optional<Logos> logos;
    bool operator==(const UiInfo &other) const = default;
};

// An mdui:IPHint: no white space, 1 to 64 characters.
struct IpHint {
    std::string text;
    bool operator==(const IpHint &other) const = default;
};

// An mdui:DomainHint: no white space, 1 to 255 characters.
struct DomainHint {
    std::string text;
    bool operator==(const DomainHint &other) const = default;
};

// An mdui:GeolocationHint: an absolute URI of 1 to 255 characters.
struct GeolocationHint {
    std::string text;
    bool operator==(const GeolocationHint &other) const = default;
};

// The hints of each kind: 1 to 64, with no two equal (descriptor_checks.cpp).
using IpHints = Items<IpHint, 1, 64>;
using DomainHints = Items<DomainHint, 1, 64>;
using GeolocationHints = Items<GeolocationHint, 1, 64>;

// mdui:DiscoHints. One list at least is there.
struct DiscoHints {
    std::optional<IpHints> ip_hints;
    std::optional<DomainHints> domain_hints;
    std::optional<GeolocationHints> geolocation_hints;
    bool operator==(const DiscoHints &other) const = default;
};

// ---- eIDAS ----

// eidas:NodeCountry: an ISO 3166-1 alpha-2 code, two capital letters.
struct NodeCountry {
    std::string text;
    bool operator==(const NodeCountry &other) const = default;
};

// The eIDAS facts of a service provider: eidas:NodeCountry in the role, and eidas:SPType
// in the entity. One of the two at least is there.
struct SpEidas {
    std::optional<NodeCountry> node_country;
    std::optional<SpType> sp_type;
    bool operator==(const SpEidas &other) const = default;
};

// The eIDAS facts of an identity provider: eidas:NodeCountry in the role.
struct IdpEidas {
    NodeCountry node_country;
    bool operator==(const IdpEidas &other) const = default;
};
