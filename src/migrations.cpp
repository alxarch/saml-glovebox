#include "migrations.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "embedded.hpp"
#include "files.hpp"
#include "refusal.hpp"
#include "replay.hpp"
#include "json/migrations.hpp"

// The version of the one canonical migration. The file is immutable: a change is a new
// version and a new row, not an edit of this one.
const int64_t REPLAY_V1_VERSION = 1;
// The CLI schema version and the backend contract are the same number. A change to one
// without the other stops the build.
static_assert(REPLAY_V1_VERSION == REPLAY_SCHEMA_VERSION);

// The migrations in order, with the SQL that the compiler put in the executable
// (embedded.cpp), as openrpc.json is.
static std::vector<json::MigrationJson> migrations() {
    std::string sql(replay_v1_sql_bytes());
    return {
        json::MigrationJson{
            .version = REPLAY_V1_VERSION,
            .name = "replay",
            .sha256 = sha256_hex(sql),
            .sql = sql,
        },
    };
}

std::string migrations_text() {
    std::string text;
    for (const json::MigrationJson &migration : migrations()) {
        text += migration.sql;
    }
    return text;
}

std::string migrations_json() {
    std::optional<std::string> text = json::migrations_text(migrations());
    if (!text.has_value()) {
        throw StartError{"the migrations cannot be written"};
    }
    return text.value() + "\n";
}

int64_t sql_schema_version() {
    int64_t version = 0;
    for (const json::MigrationJson &migration : migrations()) {
        if (migration.version > version) {
            version = migration.version;
        }
    }
    return version;
}
