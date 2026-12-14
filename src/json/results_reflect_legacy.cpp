// LEGACY, to delete after the merge with results_reflect.hpp: the code of
// results_reflect.hpp, which only encode_metadata.cpp still uses.
#include <optional>

#include "results_reflect.hpp"

namespace json {

template struct StructPart<MetadataUseOut>;

MetadataUseOut to_result(const MetadataInfo &metadata) {
    MetadataUseOut result = {
        .path = metadata.path,
        .age_seconds = metadata.age_seconds,
    };
    if (!metadata.valid_until.empty()) {
        result.valid_until = metadata.valid_until;
    }
    return result;
}

} // namespace json
