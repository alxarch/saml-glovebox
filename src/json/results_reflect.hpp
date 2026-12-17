// The mapping of the results of the methods (types.hpp) to JSON for reflect-cpp, for the
// files src/json/encode*.cpp only. It includes no header of the descriptor model.
//
// Each shape of openrpc.json has a mirror struct with the suffix Out: the names and the
// order of its members are the names and the order of the JSON. A member that the JSON
// does not always have is a std::optional, which reflect-cpp does not write when it has no
// value. The conversions (to_result) state the rules of each member: a list with no item
// that is not written, a flag that is only written when it is true, a word for an enum.
// An element and an assertion contain themselves, so they have parsers of their own that
// are not inline (shapes_reflect.hpp and the Assertion parser below).
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "../types.hpp"
#include "reflect.hpp"
#include "response.hpp"
#include "shapes_reflect.hpp"

namespace json {

struct ElementAttributeOut {
    // "" for no namespace, as for an element.
    rfl::Rename<"namespace", std::string> namespace_uri;
    std::string name;
    std::string value;
};

struct ElementOut {
    rfl::Rename<"namespace", std::string> namespace_uri;
    std::string name;
    std::optional<std::vector<ElementAttributeOut>> attributes;
    std::optional<std::vector<CallerElementChild>> children;
};

struct NameIdOut {
    std::string value;
    std::optional<std::string> format;
    std::optional<std::string> name_qualifier;
    std::optional<std::string> sp_name_qualifier;
    std::optional<std::string> sp_provided_id;
};

struct TypeNameOut {
    rfl::Rename<"namespace", std::string> namespace_uri;
    std::string name;
};

struct TypedValueOut {
    TypeNameOut type;
    std::string text;
};

struct NameIdValueOut {
    NameIdOut name_id;
};

struct ElementValueOut {
    CallerElement element;
};

struct StatusOut {
    std::string code;
    std::optional<std::vector<std::string>> sub_codes;
    std::optional<std::string> message;
    std::optional<std::vector<CallerElement>> detail;
};

struct MetadataUseOut {
    std::string path;
    std::optional<std::string> valid_until;
    int64_t age_seconds = 0;
};

struct EndpointOut {
    std::string kind;
    std::string binding;
    std::string location;
    std::optional<std::string> response_location;
    std::optional<int64_t> index;
    std::optional<bool> is_default;
};

// The members that each verified message has at its end.
struct SignatureOut {
    std::string element;
    std::optional<std::string> id;
    std::string algorithm;
    std::optional<std::string> digest;
    std::string certificate_sha256;
};

struct RemovedOut {
    std::string name;
    std::optional<std::string> id;
    std::string reason;
};

struct VerificationOut {
    std::vector<SignatureOut> signatures;
    std::vector<RemovedOut> removed;
    MetadataUseOut metadata;
};

// The fields of the replay contract. The contract is flat in `process.info.replay`, and an
// object in `response.verify.replay_contract`.
struct ReplayContractOut {
    std::string authority;
    std::string dialect;
    int64_t contract_version = 0;
    std::optional<int64_t> schema_version;
    std::optional<int64_t> function_version;
    std::optional<int64_t> script_version;
    std::optional<std::string> script_sha256;
};

// The conversions (encode_shapes.cpp).
ElementOut to_result(const CallerElement &element);
NameIdOut to_result(const NameId &name_id);
StatusOut to_result(const Status &status);
MetadataUseOut to_result(const MetadataInfo &metadata);
EndpointOut to_result(const Endpoint &endpoint);
VerificationOut to_result(const Verification &verification);
ReplayContractOut to_result(const ReplayContract &contract);

// The value of an optional struct of types.hpp as its mirror, or nothing.
template <class Out, class Value> std::optional<Out> to_result(const std::optional<Value> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return to_result(value.value());
}

// A list that is only written if it has items.
template <class Item>
std::optional<std::vector<Item>> unless_empty(const std::vector<Item> &items) {
    if (items.empty()) {
        return std::nullopt;
    }
    return items;
}

// A flag that is only written if it is true.
std::optional<bool> only_true(bool flag);

// The parts, each one in encode_shapes.cpp. They are only written.
extern template struct WritePart<NameIdOut>;
extern template struct WritePart<StatusOut>;
extern template struct WritePart<MetadataUseOut>;
extern template struct WritePart<EndpointOut>;

} // namespace json

namespace rfl::parsing {

// An assertion can have assertions in its advice. Only written (encode_shapes.cpp).
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Assertion, ::json::ReflectProcessors> {
    static void write(const ::json::ReflectWriter &writer, const Assertion &assertion,
                      const ::json::JsonArray &parent);
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::NameIdOut,
              ::json::ReflectProcessors> : ::json::WritePart<::json::NameIdOut> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::StatusOut,
              ::json::ReflectProcessors> : ::json::WritePart<::json::StatusOut> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::MetadataUseOut,
              ::json::ReflectProcessors> : ::json::WritePart<::json::MetadataUseOut> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::EndpointOut,
              ::json::ReflectProcessors> : ::json::WritePart<::json::EndpointOut> {};

} // namespace rfl::parsing
