// The JSON file of a published entity: entities/<sha1>.json of a manifest (SPECIFICATION.md,
// section 13.5.9, entity.schema.json). The facts have the structs of the descriptor, so
// this function is in a file of its own (encode_entity.cpp).
#pragma once

#include <cstdint>
#include <string>

#include <yyjson.h>

// The facts of entity_facts.hpp. Only the file that makes the facts includes that header.
struct EntityFacts;

namespace json {

// The version of the JSON file of an entity: the member "version" of the file and the number
// in the name of the file in the store.
inline constexpr int64_t ENTITY_FILE_VERSION = 3;

// The facts of one entity as one line of JSON, with a line feed.
std::string encode_entity_file(const EntityFacts &facts);

// The facts object of the entity, for the sidecar result.json of descriptor.sign.
yyjson_mut_val *entity_file_value(yyjson_mut_doc *doc, const EntityFacts &facts);

} // namespace json
