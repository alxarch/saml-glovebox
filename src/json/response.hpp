// The response object of JSON-RPC 2.0 around the result of a method, for the files of
// src/json only. request.cpp has the code of the ID.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <variant>

#include "reflect.hpp"

namespace json {

// The ID of a request, with the type that the request gives it: text, a whole number that
// int64_t holds, a larger whole number, or a number with a fraction. The response writes
// the same value.
struct RequestIdJson {
    std::variant<std::string, int64_t, uint64_t, double> value;
};

// The ID of a response: the ID of the request, or null if the request has none that could
// be read.
struct ResponseIdJson {
    std::optional<RequestIdJson> id;
};

// The ID of the JSON text `id` (Request::id), or no ID for "".
ResponseIdJson response_id(const std::string &id);

// A response with a result.
template <class Result> struct ResultResponseJson {
    rfl::Literal<"2.0"> jsonrpc;
    ResponseIdJson id;
    Result result;
};

// The text of a response line that write_json wrote. Throws the Refusal "internal_error"
// if it could not be written.
std::string response_line(const std::optional<std::string> &text);

// The response line with the result `result` for the request with the ID `id` (JSON text).
// Throws the Refusal "internal_error" if the line cannot be written.
template <class Result>
std::string write_result_response(const std::string &id, const Result &result) {
    const ResultResponseJson<Result> response = {.id = response_id(id), .result = result};
    return response_line(write_json(response));
}

} // namespace json

namespace rfl::parsing {

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::RequestIdJson,
              ::json::ReflectProcessors> {
    static Result<::json::RequestIdJson> read(const ::json::ReflectReader &reader,
                                              const ::json::ReflectInput &var);
    static void write(const ::json::ReflectWriter &writer, const ::json::RequestIdJson &id,
                      const Parent<::json::ReflectWriter>::Root &parent);
    static void write(const ::json::ReflectWriter &writer, const ::json::RequestIdJson &id,
                      const ::json::JsonObject &parent);
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::ResponseIdJson,
              ::json::ReflectProcessors> {
    static void write(const ::json::ReflectWriter &writer, const ::json::ResponseIdJson &id,
                      const ::json::JsonObject &parent);
};

} // namespace rfl::parsing
