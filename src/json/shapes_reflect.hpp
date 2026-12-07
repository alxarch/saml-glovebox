// The parsers of the shapes of SAML data that a request and a result both have, and that
// a struct cannot state: an element (CallerElement), its children, and a value of an
// attribute (AttributeValue). For the files src/json/decode*.cpp and src/json/encode*.cpp.
// decode_shapes.cpp has the reads and encode_shapes.cpp has the writes.
#pragma once

#include "../types.hpp"
#include "reflect.hpp"

namespace rfl::parsing {

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, CallerElement,
              ::json::ReflectProcessors> {
    static Result<CallerElement> read(const ::json::ReflectReader &reader,
                                      const ::json::ReflectInput &var);
    static void write(const ::json::ReflectWriter &writer, const CallerElement &element,
                      const ::json::JsonObject &parent);
    static void write(const ::json::ReflectWriter &writer, const CallerElement &element,
                      const ::json::JsonArray &parent);
};

// A child of an element: a text, or an element. Only written.
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, CallerElementChild,
              ::json::ReflectProcessors> {
    static void write(const ::json::ReflectWriter &writer, const CallerElementChild &child,
                      const ::json::JsonArray &parent);
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeValue,
              ::json::ReflectProcessors> {
    static Result<AttributeValue> read(const ::json::ReflectReader &reader,
                                       const ::json::ReflectInput &var);
    static void write(const ::json::ReflectWriter &writer, const AttributeValue &value,
                      const ::json::JsonArray &parent);
};

} // namespace rfl::parsing
