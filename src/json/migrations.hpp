// The JSON text of `saml-glovebox sql migrations --format json` (migrations.cpp).
// SPECIFICATION.md, section 6.6.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace json {

// One migration, with the names and the order of the members of the JSON.
struct MigrationJson {
    int64_t version = 0;
    std::string name;
    // The SHA-256 of the bytes of `sql`, as 64 lowercase hexadecimal digits.
    std::string sha256;
    std::string sql;
};

// The migrations as a JSON array, with no line feed. No value if the text cannot be
// written.
std::optional<std::string> migrations_text(const std::vector<MigrationJson> &migrations);

} // namespace json
