// The root object of the descriptor of a service provider.
//
// The members of the role are members of the root object (rfl::Flatten), so this file
// compiles the read and the write of each member of the role. The struct or the union of a
// member is a part, and its code is in the file of its group (descriptor_reflect.hpp).
#include "descriptor_reflect.hpp"

namespace json {

rfl::Result<SpRootJson> read_sp_root(const ReflectInput &root) {
    return rfl::json::read<SpRootJson, rfl::NoExtraFields, rfl::FailFast>(root);
}

std::string write_sp_root(const SpRootJson &root) {
    return rfl::json::write<rfl::NoExtraFields, rfl::FailFast>(root,
                                                               YYJSON_WRITE_PRETTY_TWO_SPACES);
}

} // namespace json
