// The root object of the descriptor of each role, and the functions that read and write it
// (descriptor_sp.cpp and descriptor_idp.cpp). This header has no parser: descriptor.cpp
// calls these functions, and a change of the mapping of a group does not compile it again.
#pragma once

#include <cstdint>
#include <string>

#include <rfl.hpp>

#include "../descriptor_model.hpp"
#include "reflect.hpp"

namespace json {

// The three members that are constants of the descriptor, the tag of the role, and the
// members of the role, which are members of the same object. The role is a literal here:
// the document has exactly one word for each form, and reflect-cpp checks it.

struct SpRootJson {
    std::string document;
    int64_t version = 0;
    std::string protocol;
    rfl::Literal<"sp"> role;
    rfl::Flatten<SpDescriptor> form;
};

struct IdpRootJson {
    std::string document;
    int64_t version = 0;
    std::string protocol;
    rfl::Literal<"idp"> role;
    rfl::Flatten<IdpDescriptor> form;
};

// The root object of `root`, or the error of reflect-cpp.
rfl::Result<SpRootJson> read_sp_root(const ReflectInput &root);
rfl::Result<IdpRootJson> read_idp_root(const ReflectInput &root);

// The JSON text of `root`, with two spaces for each level, and no line feed at the end.
std::string write_sp_root(const SpRootJson &root);
std::string write_idp_root(const IdpRootJson &root);

} // namespace json
