// The SQL that the gate installs, as embedded data. The process never runs SQL: the
// compiler puts the canonical migrations into the executable, and the operator prints them
// with `saml-glovebox sql migrations`. SPECIFICATION.md, section 6.6.
#pragma once

#include <cstdint>
#include <string>

// The bytes of each migration, in order. With one migration this is exactly the bytes of
// `sql/replay/0001_replay.sql`.
std::string migrations_text();

// The migrations as a JSON array: `{version, name, sha256, sql}` for each one, with the
// SHA-256 of the SQL bytes. Ends with a newline.
std::string migrations_json();

// The highest schema version of the migrations. It must match the `schema_version` of the
// backend contract.
int64_t sql_schema_version();
