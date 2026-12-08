// The migrations with reflect-cpp: an array of objects, one for each migration.
#include "migrations.hpp"

#include "reflect.hpp"

namespace json {

std::optional<std::string> migrations_text(const std::vector<MigrationJson> &migrations) {
    return write_json(migrations);
}

} // namespace json
