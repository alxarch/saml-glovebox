// The members of a descriptor as members of a JSON object, with yyjson, for the files of
// src/json/ only. encode_descriptor (descriptor.hpp) writes the descriptor with them and
// adds `keys`, and the result of metadata.describe (encode.cpp) writes its projection of the
// descriptor with them. So the two have the same names and the same forms.
#pragma once

#include <yyjson.h>

#include "../descriptor_model.hpp"

namespace json {

// Adds the members of `descriptor` to the object `root` in the order of the schema, from
// `role` to `entity_extensions`. The members `document`, `version`, `protocol`,
// `conforms_to` and `keys` are not written. A member whose list has no item is not written.
void put_saml_descriptor_members(yyjson_mut_doc *doc, yyjson_mut_val *root,
                                 const SamlDescriptor &descriptor);

} // namespace json
