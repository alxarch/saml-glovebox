// LEGACY, to delete after the merge: what encode_metadata.cpp still needs of the mapping of
// the results to JSON for reflect-cpp. The results of the other methods are plain yyjson
// code (results.hpp). When encode_metadata.cpp does not include this header, delete it and
// results_reflect_legacy.cpp.
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "../types.hpp"
#include "reflect.hpp"
#include "response.hpp"

namespace json {

struct MetadataUseOut {
    std::string path;
    std::optional<std::string> valid_until;
    int64_t age_seconds = 0;
};

// The conversion (results_reflect_legacy.cpp).
MetadataUseOut to_result(const MetadataInfo &metadata);

// The part (results_reflect_legacy.cpp).
extern template struct StructPart<MetadataUseOut>;

} // namespace json

namespace rfl::parsing {

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::MetadataUseOut,
              ::json::ReflectProcessors> : ::json::StructPart<::json::MetadataUseOut> {};

} // namespace rfl::parsing
