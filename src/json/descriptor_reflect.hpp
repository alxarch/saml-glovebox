// The mapping of the descriptor model (descriptor_model.hpp) to JSON for reflect-cpp: the
// headers of all groups of parts, and the root objects. A file that reads or writes a full
// role includes it: descriptor_sp.cpp, descriptor_idp.cpp and encode_metadata.cpp. A file
// that uses the parts of one group includes the header of that group.
//
// reflect-cpp takes the structure of a `struct` from its fields alone. The group headers add
// the things that a C++ type cannot state:
// - the word of each value of an `enum class` in the JSON: the functions of words.hpp and
//   algorithms.hpp, which the mapping calls (descriptor_parts.hpp);
// - the tag of each union: a std::variant has none, so a union is read and written as an
//   `rfl::TaggedUnion` of its forms, which reads the tag member of the JSON. The word of the
//   tag of each form is in the header of its group (`make_tag`), and not in the model;
// - the name of a member, where the JSON name is not the C++ name: `namespace_uri` is
//   `namespace` in the JSON. The mirror structs of descriptor_texts.hpp and
//   descriptor_extensions.hpp state that name.
//
// The groups: descriptor_texts.hpp (the values that each group uses, the texts, the
// organization, the contacts, the registration, the attributes), descriptor_endpoints.hpp,
// descriptor_ui.hpp, descriptor_keys.hpp (with the algorithms and the scopes) and
// descriptor_extensions.hpp. descriptor_parts.hpp has the templates of the parts.
#pragma once

#include "descriptor_endpoints.hpp"
#include "descriptor_extensions.hpp"
#include "descriptor_keys.hpp"
#include "descriptor_parts.hpp"
#include "descriptor_roots.hpp"
#include "descriptor_texts.hpp"
#include "descriptor_ui.hpp"
