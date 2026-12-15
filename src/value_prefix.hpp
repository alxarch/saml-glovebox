// The namespace prefixes that a verified signature covers for a QName that only an attribute
// value uses (xsi:type). SPECIFICATION.md, section 6.3.1.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// The coverage that a verified signature gives to the namespace prefix of a value QName.
// UNRESTRICTED is the trust of the metadata source (metadata.trust: source): no signature
// coverage check applies. PREFIX_LIST is a verified signature: only a prefix in its
// effective exclusive canonicalization PrefixList is covered; an empty list covers none.
struct ValuePrefixCoverage {
    enum class Kind : std::uint8_t {
        UNRESTRICTED,
        PREFIX_LIST,
    };

    Kind kind = Kind::PREFIX_LIST;
    // The PrefixList words, with "#default" for the default namespace.
    std::vector<std::string> prefixes;

    // The coverage of a trusted source: every prefix is covered.
    static ValuePrefixCoverage unrestricted();
    // The coverage of a verified signature with this effective PrefixList.
    static ValuePrefixCoverage from_prefixes(std::vector<std::string> prefixes);
};

// True if the PrefixList `prefixes` names the prefix `prefix`: the prefix itself, or
// "#default" when `prefix` is "".
bool prefix_list_covers(const std::vector<std::string> &prefixes, std::string_view prefix);

// True if `coverage` covers the namespace prefix `prefix` of an attribute value QName.
bool covers_value_prefix(const ValuePrefixCoverage &coverage, std::string_view prefix);
