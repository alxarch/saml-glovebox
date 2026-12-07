// The form of each value of a descriptor that descriptor.schema.json states and that a C++
// type cannot: the pattern of a text, its length, the number of items of a list, the
// uniqueness of the items, and the members that one of them needs.
//
// reflect-cpp states the structure: the members, their names, the tag of each union and the
// type of each value. It does not state a pattern, a length or a range. Those checks are
// plain C++ on the decoded structs, and they throw DescriptorError with the first problem.
#pragma once

#include "../descriptor_model.hpp"

namespace json {

// The checks of the form of `descriptor`. Throws DescriptorError with the code of the first
// problem:
//   descriptor-JSON-02  a value does not have the form of the schema. The pointer names the
//                       place;
//   descriptor-ID-01    entity_id is more than 1024 bytes;
//   descriptor-TEXT-01  a text is more bytes than its maximum in characters;
//   descriptor-TEXT-02  a text has U+FFFE or U+FFFF.
void check_descriptor(const SamlDescriptor &descriptor);

} // namespace json
