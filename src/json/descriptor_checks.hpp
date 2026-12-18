// The rules of descriptor.schema.json that the type of one value cannot state, and the
// rules on the bytes of a text.
//
// The descriptor reader checks the structure and the form of each value: the members, their
// names, the tag of each union, the pattern, the length and the range of each value, and the
// number of items of each list (descriptor_parts.hpp). These checks are plain C++ on the decoded
// structs, and they throw DescriptorError with the first problem:
// - the rules on more than one value: two equal items (uniqueItems), the list of
//   conforms_to, one key that can sign (contains), an object with no member
//   (minProperties), the eidas member with eidas in conforms_to;
// - the rules with `not` and the names of the extension attributes (propertyNames): a
//   reserved namespace and a value with the form of a QName are not ctre patterns;
// - the key transport ECDH-ES, which the enum of the model has and the schema does not;
// - the bytes of a text: the schema counts characters, and the XML counts bytes.
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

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

// The error descriptor-JSON-02 for the value at `pointer`.
DescriptorError form_error(const std::string &pointer, const std::string &message);

// The JSON pointer of a member of the object at `pointer` (RFC 6901: "~" is "~0" and "/"
// is "~1").
std::string member_pointer(const std::string &pointer, std::string_view name);

// The JSON pointer of an item of the array at `pointer`.
std::string item_pointer(const std::string &pointer, size_t index);

} // namespace json
