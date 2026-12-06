// The JSON text of a descriptor to its structs, and the structs to JSON text.
// SPECIFICATION.md, section 13.1.1, and descriptor.schema.json.
//
// The decoder states the form of the document that descriptor.schema.json states, and no
// more: the type, the presence and the range of each member, the closed objects, the words
// of each list and the tags of the choices. It sets no default: the descriptor has none.
// The rules of the profiles of `conforms_to` and the rules with a code are functions on
// the structs (descriptor_rules.hpp). The executable does not load the schema; a test
// compares the executable and the schema for each example.
#pragma once

#include <string>
#include <string_view>

#include "../descriptor_model.hpp"

namespace json {

// The descriptor of a JSON text. Throws DescriptorError with the code of the first
// problem, in this order:
//   descriptor-JSON-01  the text is not strict JSON: UTF-8, no member two times in an
//                       object, no data after the value, 64 levels and 1 MiB at most;
//   descriptor-VERSION-01  `document` is not "saml-glovebox-descriptor", or `version` is not 1;
//   descriptor-PROTOCOL-01 `protocol` is not "saml";
//   descriptor-JSON-02  a value does not have the form of the schema. The pointer names
//                       the place;
//   descriptor-ID-01    entity_id is more than 1024 bytes;
//   descriptor-TEXT-01  a text is more bytes than its maximum in characters;
//   descriptor-TEXT-02  a text has U+FFFE or U+FFFF.
SamlDescriptor decode_descriptor(std::string_view text);

// The JSON text of a descriptor, with two spaces for each level and a line feed at the
// end. The members are in the order of the schema.
std::string encode_descriptor(const SamlDescriptor &descriptor);

} // namespace json
