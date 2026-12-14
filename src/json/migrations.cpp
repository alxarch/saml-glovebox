// The migrations with yyjson: an array of objects, one for each migration.
#include "migrations.hpp"

#include "yy.hpp"

namespace json {

std::optional<std::string> migrations_text(const std::vector<MigrationJson> &migrations) {
    const MutDoc doc = new_document();
    yyjson_mut_val *array = yyjson_mut_arr(doc.get());
    for (const MigrationJson &migration : migrations) {
        yyjson_mut_val *object = yyjson_mut_obj(doc.get());
        put_integer(doc.get(), object, "version", migration.version);
        put_text(doc.get(), object, "name", migration.name);
        put_text(doc.get(), object, "sha256", migration.sha256);
        put_text(doc.get(), object, "sql", migration.sql);
        yyjson_mut_arr_append(array, object);
    }
    return write_document(doc.get(), array);
}

} // namespace json
