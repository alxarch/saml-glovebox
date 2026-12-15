#include "value_prefix.hpp"

#include <utility>

ValuePrefixCoverage ValuePrefixCoverage::unrestricted() {
    return {.kind = Kind::UNRESTRICTED};
}

ValuePrefixCoverage ValuePrefixCoverage::from_prefixes(std::vector<std::string> prefixes) {
    return {.kind = Kind::PREFIX_LIST, .prefixes = std::move(prefixes)};
}

bool prefix_list_covers(const std::vector<std::string> &prefixes, std::string_view prefix) {
    std::string word = prefix.empty() ? std::string("#default") : std::string(prefix);
    for (const std::string &item : prefixes) {
        if (item == word) {
            return true;
        }
    }
    return false;
}

bool covers_value_prefix(const ValuePrefixCoverage &coverage, std::string_view prefix) {
    if (coverage.kind == ValuePrefixCoverage::Kind::UNRESTRICTED) {
        return true;
    }
    return prefix_list_covers(coverage.prefixes, prefix);
}
