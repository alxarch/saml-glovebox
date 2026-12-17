// The envelope of JSON-RPC 2.0. The checks of a request line are in the order of
// SPECIFICATION.md, section 4.2, each with its own detail: they read the members of the
// root object one by one, so that the first problem gives the error.
#include "request.hpp"

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

#include "../embedded.hpp"
#include "../limits.hpp"
#include "../mode.hpp"
#include "levels.hpp"
#include "yy.hpp"

namespace json {

// The first problem of a request line: the code (invalid_request or invalid_params), the
// detail and the message of the refusal.
struct RequestProblem {
    int32_t code = CODE_INVALID_REQUEST;
    ErrorDetail detail = ErrorDetail::WRONG_TYPE;
    std::string message;
};

// What the checks of JSON-RPC 2.0 found in a request line: the ID as JSON text if the line
// has one that a response can have, the method, and the first problem.
struct Envelope {
    std::optional<std::string> id;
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

// The ID `id` as JSON text, with the type that the request gave it, or nothing if it is
// not text or a number.
static std::optional<std::string> id_text(yyjson_val *id) {
    if (!yyjson_is_str(id) && !yyjson_is_num(id)) {
        return std::nullopt;
    }
    MutDoc doc = new_document();
    return write_document(doc.get(), yyjson_val_mut_copy(doc.get(), id));
}

// The checks of the envelope, for the root value of a request line. A problem of the
// request is the `problem` of the result, so that the ID that the line has stays for the
// response.
static Envelope check_envelope(yyjson_val *root) {
    Envelope envelope;
    if (yyjson_is_arr(root)) {
        envelope.problem = RequestProblem{.detail = ErrorDetail::BATCH,
                                          .message = "a batch of requests is not permitted"};
        return envelope;
    }
    if (!yyjson_is_obj(root)) {
        envelope.problem = RequestProblem{.detail = ErrorDetail::NOT_AN_OBJECT,
                                          .message = "a request must be a JSON object"};
        return envelope;
    }

    // The response to a bad request has the ID of the request if it has one.
    envelope.id = id_text(member_of(root, "id"));

    // Each member must be one of the four that a request has, and each name is there one
    // time.
    std::set<std::string> names;
    for (const std::pair<std::string, yyjson_val *> &member : members_of(root)) {
        const std::string &name = member.first;
        if (name != "jsonrpc" && name != "id" && name != "method" && name != "params") {
            envelope.problem =
                RequestProblem{.detail = ErrorDetail::UNKNOWN_MEMBER,
                               .message = "a request has only jsonrpc, id, method, params"};
            return envelope;
        }
        if (!names.insert(name).second) {
            envelope.problem = RequestProblem{.detail = ErrorDetail::DUPLICATE_MEMBER,
                                              .message = "a request has each member one time"};
            return envelope;
        }
    }

    if (text_of(member_of(root, "jsonrpc")) != "2.0") {
        envelope.problem =
            RequestProblem{.detail = ErrorDetail::VERSION, .message = "jsonrpc must be \"2.0\""};
        return envelope;
    }

    if (!envelope.id.has_value()) {
        // JSON-RPC gives no answer to a request with no ID. Here each line gets an answer,
        // so the caller cannot wait for one that does not come.
        envelope.problem =
            RequestProblem{.detail = ErrorDetail::ID,
                           .message = "a request must have an id that is text or a number"};
        return envelope;
    }

    std::optional<std::string> method = text_of(member_of(root, "method"));
    if (!method.has_value()) {
        envelope.problem =
            RequestProblem{.detail = ErrorDetail::METHOD, .message = "method must be text"};
        return envelope;
    }
    envelope.method = method.value();

    yyjson_val *params = member_of(root, "params");
    if (params != nullptr && !yyjson_is_obj(params)) {
        envelope.problem =
            RequestProblem{.code = CODE_INVALID_PARAMS,
                           .detail = ErrorDetail::NOT_AN_OBJECT,
                           .message = "params must be an object: parameters are by name"};
    }
    return envelope;
}

// The envelope of a request line, or nothing if the line is not strict JSON in UTF-8 or
// has more levels than MAX_JSON_DEPTH.
static std::optional<Envelope> read_envelope(const std::string &line) {
    if (json_depth(line) > MAX_JSON_DEPTH) {
        return std::nullopt;
    }
    // yyjson refuses text that is not UTF-8, and JSON that is not standard.
    Doc document = read_document(line);
    if (document == nullptr) {
        return std::nullopt;
    }
    return check_envelope(yyjson_doc_get_root(document.get()));
}

Request read_request(const std::string &line) {
    if (json_depth(line) > MAX_JSON_DEPTH) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::JSON_DEPTH,
            .message = "the JSON of the request has too many levels",
        };
    }
    std::optional<Envelope> envelope = read_envelope(line);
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
    const std::optional<std::string> &id = envelope.value().id;
    if (!id.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_REQUEST,
            .detail = ErrorDetail::ID,
            .message = "a request must have an id that is text or a number",
        };
    }
    return Request{.id = id.value(), .method = envelope.value().method};
}

std::string read_request_id(const std::string &line) {
    std::optional<Envelope> envelope = read_envelope(line);
    if (!envelope.has_value()) {
        return "";
    }
    return envelope.value().id.value_or("");
}

// ---- The error response ----

// Adds the member `name` to `object` if `text` is not empty.
static void put_unless_empty(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                             const std::string &text) {
    if (!text.empty()) {
        put_text(doc, object, name, text);
    }
}

// The rule in data.rule, if there is one.
static std::optional<std::string> optional_rule_text(const std::optional<ErrorRule> &rule) {
    if (!rule.has_value()) {
        return std::nullopt;
    }
    return std::string(error_rule_text(rule.value()));
}

std::string write_error_response(const std::string &id, const Refusal &refusal) {
    MutDoc document = new_document();
    yyjson_mut_doc *doc = document.get();

    // The member `data` of an error. A member of the kind of the error is only there if it
    // is not empty. The order is: reason, detail, rule, cause, check, entity, path.
    yyjson_mut_val *data = yyjson_mut_obj(doc);
    put_text(doc, data, "reason", error_reason_text(refusal.reason));
    put_text(doc, data, "detail", refusal_detail_text(refusal.detail));
    put_optional_text(doc, data, "rule", optional_rule_text(refusal.rule));
    if (const MetadataErrorData *metadata = std::get_if<MetadataErrorData>(&refusal.data)) {
        put_text(doc, data, "cause", metadata_cause_text(metadata->cause));
        put_unless_empty(doc, data, "entity", metadata->entity);
        put_unless_empty(doc, data, "path", metadata->path);
    } else if (const ConditionErrorData *condition =
                   std::get_if<ConditionErrorData>(&refusal.data)) {
        put_text(doc, data, "check", condition_check_text(condition->check));
    } else if (const IssuerErrorData *issuer = std::get_if<IssuerErrorData>(&refusal.data)) {
        put_unless_empty(doc, data, "entity", issuer->entity);
    }

    yyjson_mut_val *error = yyjson_mut_obj(doc);
    put_integer(doc, error, "code", static_cast<int32_t>(error_code(refusal.reason)));
    put_text(doc, error, "message", refusal.message);
    put_value(doc, error, "data", data);

    yyjson_mut_val *response = yyjson_mut_obj(doc);
    put_text(doc, response, "jsonrpc", "2.0");
    put_value(doc, response, "id", id_value(doc, id));
    put_value(doc, response, "error", error);
    // An error response must never be an empty line: the caller would wait for a response
    // that it cannot parse. If the error data cannot be written (for example it has text
    // that is not UTF-8), the line is a constant internal error. This is a defect of the
    // process and not a cause of the message, so the constant is enough to fail closed.
    static const std::string FALLBACK =
        R"({"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error","data":{"reason":"internal_error","detail":"response"}}})";
    return write_document(doc, response).value_or(FALLBACK);
}

// ---- rpc.discover ----

// The OpenRPC document. load_openrpc sets it, and it stays to the end of the process.
static Doc openrpc_document;

void load_openrpc() {
    Doc document = read_document(openrpc_bytes());
    if (document == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SCHEMA,
            .message = "the OpenRPC document of the executable is not JSON",
        };
    }
    openrpc_document = std::move(document);
}

// True if the method object has the tag `name`.
static bool method_has_tag(yyjson_val *method, std::string_view name) {
    yyjson_val *tags = member_of(method, "tags");
    for (yyjson_val *tag : items_of(tags)) {
        std::optional<std::string> tag_name = text_of(member_of(tag, "name"));
        if (tag_name.has_value() && tag_name.value() == name) {
            return true;
        }
    }
    return false;
}

static std::string method_name_of(yyjson_val *method) {
    return text_of(member_of(method, "name")).value_or("");
}

// The OpenRPC value with only the methods of `mode`.
static yyjson_mut_val *filtered_openrpc(yyjson_mut_doc *doc, const std::string &id, Mode mode,
                                       bool self_metadata) {
    yyjson_val *root = yyjson_doc_get_root(openrpc_document.get());
    if (mode == Mode::LEGACY) {
        return yyjson_val_mut_copy(doc, root);
    }
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    for (const char *name : {"openrpc", "info", "components"}) {
        yyjson_val *value = member_of(root, name);
        if (value != nullptr) {
            put_value(doc, object, name, yyjson_val_mut_copy(doc, value));
        }
    }
    yyjson_mut_val *methods = yyjson_mut_arr(doc);
    yyjson_val *source_methods = member_of(root, "methods");
    for (yyjson_val *method : items_of(source_methods)) {
        std::string method_name = method_name_of(method);
        if (method_name == "metadata.self" &&
            (!self_metadata || mode == Mode::METADATA || mode == Mode::PUBLISH)) {
            continue;
        }
        if (method_has_tag(method, mode_text(mode))) {
            yyjson_mut_arr_append(methods, yyjson_val_mut_copy(doc, method));
        }
    }
    put_value(doc, object, "methods", methods);
    (void)id;
    return object;
}

std::string write_openrpc_response(const std::string &id, Mode mode, bool self_metadata) {
    MutDoc document = new_document();
    yyjson_mut_val *root = filtered_openrpc(document.get(), id, mode, self_metadata);
    return result_response(document.get(), id, root);
}
}

} // namespace json
