// The envelope of JSON-RPC 2.0 with reflect-cpp. The checks of a request line are in the
// order of SPECIFICATION.md, section 4.2, each with its own detail: they read the members
// of the root object one by one, so that the first problem gives the error.
#include "request.hpp"

#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "../embedded.hpp"
#include "../limits.hpp"
#include "levels.hpp"
#include "reflect.hpp"
#include "response.hpp"

namespace json {

// The first problem of a request line: the code (invalid_request or invalid_params), the
// detail and the message of the refusal.
struct RequestProblem {
    int32_t code = CODE_INVALID_REQUEST;
    ErrorDetail detail = ErrorDetail::WRONG_TYPE;
    std::string message;
};

// What the checks of JSON-RPC 2.0 found in a request line: the ID if the line has one that
// a response can have, the method, and the first problem.
struct EnvelopeJson {
    std::optional<RequestIdJson> id;
    std::string method;
    std::optional<RequestProblem> problem;
};

// The refusal of a problem of a request line.
static Refusal request_refusal(const RequestProblem &problem) {
    if (problem.code == CODE_INVALID_PARAMS) {
        return Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = problem.detail,
            .message = problem.message,
        };
    }
    return Refusal{
        .reason = ErrorReason::INVALID_REQUEST,
        .detail = problem.detail,
        .message = problem.message,
    };
}

} // namespace json

namespace rfl::parsing {

Result<::json::RequestIdJson>
Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::RequestIdJson,
       ::json::ReflectProcessors>::read(const ::json::ReflectReader &reader,
                                        const ::json::ReflectInput &var) {
    Result<std::string> text = reader.to_basic_type<std::string>(var);
    if (text) {
        return ::json::RequestIdJson{.value = text.value()};
    }
    // A whole number that is not negative, then a negative one, then a number with a
    // fraction: each keeps its type in the response.
    Result<uint64_t> whole = reader.to_basic_type<uint64_t>(var);
    if (whole) {
        if (whole.value() <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            return ::json::RequestIdJson{.value = static_cast<int64_t>(whole.value())};
        }
        return ::json::RequestIdJson{.value = whole.value()};
    }
    Result<int64_t> negative = reader.to_basic_type<int64_t>(var);
    if (negative) {
        return ::json::RequestIdJson{.value = negative.value()};
    }
    Result<double> number = reader.to_basic_type<double>(var);
    if (number) {
        return ::json::RequestIdJson{.value = number.value()};
    }
    return error("the id is not text or a number");
}

void Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::RequestIdJson,
            ::json::ReflectProcessors>::write(const ::json::ReflectWriter &writer,
                                              const ::json::RequestIdJson &id,
                                              const Parent<::json::ReflectWriter>::Root &parent) {
    std::visit(
        [&writer, &parent](const auto &value) {
            using Value = std::remove_cvref_t<decltype(value)>;
            ::json::ReflectParser<Value>::write(writer, value, parent);
        },
        id.value);
}

void Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::RequestIdJson,
            ::json::ReflectProcessors>::write(const ::json::ReflectWriter &writer,
                                              const ::json::RequestIdJson &id,
                                              const ::json::JsonObject &parent) {
    std::visit(
        [&writer, &parent](const auto &value) {
            using Value = std::remove_cvref_t<decltype(value)>;
            ::json::ReflectParser<Value>::write(writer, value, parent);
        },
        id.value);
}

void Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::ResponseIdJson,
            ::json::ReflectProcessors>::write(const ::json::ReflectWriter &writer,
                                              const ::json::ResponseIdJson &id,
                                              const ::json::JsonObject &parent) {
    if (!id.id.has_value()) {
        Parent<::json::ReflectWriter>::add_null(writer, parent);
        return;
    }
    ::json::ReflectParser<::json::RequestIdJson>::write(writer, id.id.value(), parent);
}

// The checks of the envelope. The read always gives an EnvelopeJson: a problem of the
// request is its `problem`, so that the ID that the line has stays for the response.
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::EnvelopeJson,
              ::json::ReflectProcessors> {
    static Result<::json::EnvelopeJson> read(const ::json::ReflectReader &reader,
                                             const ::json::ReflectInput &var);
};

Result<::json::EnvelopeJson>
Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::EnvelopeJson,
       ::json::ReflectProcessors>::read(const ::json::ReflectReader &reader,
                                        const ::json::ReflectInput &var) {
    ::json::EnvelopeJson envelope;
    if (reader.to_array(var)) {
        envelope.problem = ::json::RequestProblem{
            .detail = ErrorDetail::BATCH, .message = "a batch of requests is not permitted"};
        return envelope;
    }
    Result<::json::ReflectReader::InputObjectType> root = reader.to_object(var);
    if (!root) {
        envelope.problem = ::json::RequestProblem{.detail = ErrorDetail::NOT_AN_OBJECT,
                                                  .message = "a request must be a JSON object"};
        return envelope;
    }

    // The response to a bad request has the ID of the request if it has one.
    Result<::json::ReflectInput> id = reader.get_field_from_object("id", root.value());
    if (id) {
        Result<::json::RequestIdJson> usable =
            ::json::ReflectParser<::json::RequestIdJson>::read(reader, id.value());
        if (usable) {
            envelope.id = usable.value();
        }
    }

    // Each member must be one of the four that a request has.
    std::set<std::string> names;
    for (const std::pair<std::string, ::json::ReflectInput> &member :
         ::json::members_of(reader, var)
             .value_or(std::vector<std::pair<std::string, ::json::ReflectInput>>{})) {
        const std::string &name = member.first;
        if (name != "jsonrpc" && name != "id" && name != "method" && name != "params") {
            envelope.problem =
                ::json::RequestProblem{.detail = ErrorDetail::UNKNOWN_MEMBER,
                                       .message = "a request has only jsonrpc, id, method, params"};
            return envelope;
        }
        if (!names.insert(name).second) {
            envelope.problem =
                ::json::RequestProblem{.detail = ErrorDetail::DUPLICATE_MEMBER,
                                       .message = "a request has each member one time"};
            return envelope;
        }
    }

    Result<std::string> version = reader.get_field_from_object("jsonrpc", root.value())
                                      .and_then([&reader](const ::json::ReflectInput &value) {
                                          return reader.to_basic_type<std::string>(value);
                                      });
    if (!version || version.value() != "2.0") {
        envelope.problem = ::json::RequestProblem{.detail = ErrorDetail::VERSION,
                                                  .message = "jsonrpc must be \"2.0\""};
        return envelope;
    }

    if (!envelope.id.has_value()) {
        // JSON-RPC gives no answer to a request with no ID. Here each line gets an answer,
        // so the caller cannot wait for one that does not come.
        envelope.problem =
            ::json::RequestProblem{.detail = ErrorDetail::ID,
                                   .message = "a request must have an id that is text or a number"};
        return envelope;
    }

    Result<std::string> method = reader.get_field_from_object("method", root.value())
                                     .and_then([&reader](const ::json::ReflectInput &value) {
                                         return reader.to_basic_type<std::string>(value);
                                     });
    if (!method) {
        envelope.problem =
            ::json::RequestProblem{.detail = ErrorDetail::METHOD, .message = "method must be text"};
        return envelope;
    }
    envelope.method = method.value();

    Result<::json::ReflectInput> params = reader.get_field_from_object("params", root.value());
    if (params && !reader.to_object(params.value())) {
        envelope.problem =
            ::json::RequestProblem{.code = CODE_INVALID_PARAMS,
                                   .detail = ErrorDetail::NOT_AN_OBJECT,
                                   .message = "params must be an object: parameters are by name"};
    }
    return envelope;
}

} // namespace rfl::parsing

namespace json {

// The ID as JSON text.
static std::string id_text(const RequestIdJson &id) {
    return write_json(id).value_or("");
}

// The envelope of a request line, or nothing if the line is not strict JSON in UTF-8 or
// has more levels than MAX_JSON_DEPTH.
static std::optional<EnvelopeJson> read_envelope(const std::string &line) {
    if (json_depth(line) > MAX_JSON_DEPTH) {
        return std::nullopt;
    }
    rfl::Result<EnvelopeJson> envelope = read_json<EnvelopeJson>(line);
    if (!envelope) {
        return std::nullopt;
    }
    return envelope.value();
}

Request read_request(const std::string &line) {
    if (json_depth(line) > MAX_JSON_DEPTH) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::JSON_DEPTH,
            .message = "the JSON of the request has too many levels",
        };
    }
    // yyjson refuses text that is not UTF-8, and JSON that is not standard.
    std::optional<EnvelopeJson> envelope = read_envelope(line);
    if (!envelope.has_value()) {
        throw Refusal{
            .reason = ErrorReason::PARSE_ERROR,
            .detail = ErrorDetail::NOT_JSON,
            .message = "the line is not JSON",
        };
    }
    const std::optional<RequestProblem> &problem = envelope.value().problem;
    if (problem.has_value()) {
        throw request_refusal(problem.value());
    }
    const std::optional<RequestIdJson> &id = envelope.value().id;
    if (!id.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_REQUEST,
            .detail = ErrorDetail::ID,
            .message = "a request must have an id that is text or a number",
        };
    }
    return Request{.id = id_text(id.value()), .method = envelope.value().method};
}

std::string read_request_id(const std::string &line) {
    std::optional<EnvelopeJson> envelope = read_envelope(line);
    if (!envelope.has_value() || !envelope.value().id.has_value()) {
        return "";
    }
    return id_text(envelope.value().id.value());
}

ResponseIdJson response_id(const std::string &id) {
    if (id.empty()) {
        return ResponseIdJson{};
    }
    rfl::Result<RequestIdJson> read = read_json<RequestIdJson>(id);
    if (!read) {
        return ResponseIdJson{};
    }
    return ResponseIdJson{.id = read.value()};
}

std::string response_line(const std::optional<std::string> &text) {
    if (!text.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::RESPONSE,
            .message = "the response cannot be written as JSON",
        };
    }
    return text.value();
}

// ---- The error response ----

// The member `data` of an error. A member of the kind of the error is only there if it is
// not empty.
struct ErrorDataJson {
    std::string reason;
    std::string detail;
    std::optional<std::string> rule;
    std::optional<std::string> cause;
    std::optional<std::string> check;
    std::optional<std::string> entity;
    std::optional<std::string> path;
};

struct ErrorJson {
    int32_t code = 0;
    std::string message;
    ErrorDataJson data;
};

struct ErrorResponseJson {
    rfl::Literal<"2.0"> jsonrpc;
    ResponseIdJson id;
    ErrorJson error;
};

// A text that is only in the JSON if it is not empty.
static std::optional<std::string> unless_empty(const std::string &text) {
    if (text.empty()) {
        return std::nullopt;
    }
    return text;
}

// The rule in data.rule, if there is one.
static std::optional<std::string> optional_rule_text(const std::optional<ErrorRule> &rule) {
    if (!rule.has_value()) {
        return std::nullopt;
    }
    return std::string(error_rule_text(rule.value()));
}

std::string write_error_response(const std::string &id, const Refusal &refusal) {
    ErrorDataJson data = {
        .reason = std::string(error_reason_text(refusal.reason)),
        .detail = std::string(refusal_detail_text(refusal.detail)),
        .rule = optional_rule_text(refusal.rule),
    };
    if (const MetadataErrorData *metadata = std::get_if<MetadataErrorData>(&refusal.data)) {
        data.cause = std::string(metadata_cause_text(metadata->cause));
        data.entity = unless_empty(metadata->entity);
        data.path = unless_empty(metadata->path);
    } else if (const ConditionErrorData *condition =
                   std::get_if<ConditionErrorData>(&refusal.data)) {
        data.check = std::string(condition_check_text(condition->check));
    } else if (const IssuerErrorData *issuer = std::get_if<IssuerErrorData>(&refusal.data)) {
        data.entity = unless_empty(issuer->entity);
    }
    const ErrorResponseJson response = {
        .id = response_id(id),
        .error = {.code = static_cast<int32_t>(error_code(refusal.reason)),
                  .message = refusal.message,
                  .data = data},
    };
    // An error response must never be an empty line: the caller would wait for a response
    // that it cannot parse. If the error data cannot be written (for example it has text
    // that is not UTF-8), the line is a constant internal error. This is a defect of the
    // process and not a cause of the message, so the constant is enough to fail closed.
    static const std::string FALLBACK =
        R"({"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error","data":{"reason":"internal_error","detail":"response"}}})";
    return write_json(response).value_or(FALLBACK);
}

// ---- rpc.discover ----

// The OpenRPC document as JSON values. load_openrpc sets it, and it stays to the end of the
// process.
static rfl::Generic openrpc_document;

void load_openrpc() {
    std::string_view bytes = openrpc_bytes();
    rfl::Result<rfl::Generic> document = rfl::json::read<rfl::Generic>(bytes);
    if (!document) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SCHEMA,
            .message = "the OpenRPC document of the executable is not JSON",
        };
    }
    openrpc_document = document.value();
}

std::string write_openrpc_response(const std::string &id) {
    return write_result_response(id, openrpc_document);
}

} // namespace json
