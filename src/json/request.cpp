// The envelope of JSON-RPC 2.0. The checks of a request line are in the order of
// SPECIFICATION.md, section 4.2, each with its own detail: they read the members of the
// root object one by one, so that the first problem gives the error.
#include "request.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

#include "../embedded.hpp"
#include "../limits.hpp"
#include "levels.hpp"
#include "yy.hpp"

namespace json {

// The first problem of a request line: the code (invalid_request or invalid_params), the
// detail and the message of the refusal.
struct RequestProblem {
    int32_t code = CODE_INVALID_REQUEST;
    std::string detail;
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
        return invalid_params(problem.detail, problem.message);
    }
    return invalid_request(problem.detail, problem.message);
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
        envelope.problem =
            RequestProblem{.detail = "batch", .message = "a batch of requests is not permitted"};
        return envelope;
    }
    if (!yyjson_is_obj(root)) {
        envelope.problem =
            RequestProblem{.detail = "not_an_object", .message = "a request must be a JSON object"};
        return envelope;
    }

    // The response to a bad request has the ID of the request if it has one.
    envelope.id = id_text(member_of(root, "id"));

    // Each member must be one of the four that a request has.
    for (const std::pair<std::string, yyjson_val *> &member : members_of(root)) {
        const std::string &name = member.first;
        if (name != "jsonrpc" && name != "id" && name != "method" && name != "params") {
            envelope.problem =
                RequestProblem{.detail = "unknown_member",
                               .message = "a request has only jsonrpc, id, method, params"};
            return envelope;
        }
    }

    if (text_of(member_of(root, "jsonrpc")) != "2.0") {
        envelope.problem =
            RequestProblem{.detail = "version", .message = "jsonrpc must be \"2.0\""};
        return envelope;
    }

    if (!envelope.id.has_value()) {
        // JSON-RPC gives no answer to a request with no ID. Here each line gets an answer,
        // so the caller cannot wait for one that does not come.
        envelope.problem = RequestProblem{
            .detail = "id", .message = "a request must have an id that is text or a number"};
        return envelope;
    }

    std::optional<std::string> method = text_of(member_of(root, "method"));
    if (!method.has_value()) {
        envelope.problem = RequestProblem{.detail = "method", .message = "method must be text"};
        return envelope;
    }
    envelope.method = method.value();

    yyjson_val *params = member_of(root, "params");
    if (params != nullptr && !yyjson_is_obj(params)) {
        envelope.problem =
            RequestProblem{.code = CODE_INVALID_PARAMS,
                           .detail = "not_an_object",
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
        throw limit_error("json_depth", "the JSON of the request has too many levels");
    }
    std::optional<Envelope> envelope = read_envelope(line);
    if (!envelope.has_value()) {
        throw parse_error("not_json", "the line is not JSON");
    }
    const std::optional<RequestProblem> &problem = envelope.value().problem;
    if (problem.has_value()) {
        throw request_refusal(problem.value());
    }
    const std::optional<std::string> &id = envelope.value().id;
    if (!id.has_value()) {
        throw invalid_request("id", "a request must have an id that is text or a number");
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

std::string write_error_response(const std::string &id, const Refusal &refusal) {
    MutDoc document = new_document();
    yyjson_mut_doc *doc = document.get();

    // The member `data` of an error. A member of the kind of the error is only there if it
    // is not empty. The order is: reason, detail, rule, cause, check, entity, path.
    yyjson_mut_val *data = yyjson_mut_obj(doc);
    put_text(doc, data, "reason", refusal.reason);
    put_text(doc, data, "detail", refusal.detail);
    put_optional_text(doc, data, "rule", refusal.rule);
    if (const MetadataErrorData *metadata = std::get_if<MetadataErrorData>(&refusal.data)) {
        put_unless_empty(doc, data, "cause", metadata->cause);
        put_unless_empty(doc, data, "entity", metadata->entity);
        put_unless_empty(doc, data, "path", metadata->path);
    } else if (const ConditionErrorData *condition =
                   std::get_if<ConditionErrorData>(&refusal.data)) {
        put_unless_empty(doc, data, "check", condition->check);
    } else if (const IssuerErrorData *issuer = std::get_if<IssuerErrorData>(&refusal.data)) {
        put_unless_empty(doc, data, "entity", issuer->entity);
    }

    yyjson_mut_val *error = yyjson_mut_obj(doc);
    put_integer(doc, error, "code", refusal.code);
    put_text(doc, error, "message", refusal.message);
    put_value(doc, error, "data", data);

    yyjson_mut_val *response = yyjson_mut_obj(doc);
    put_text(doc, response, "jsonrpc", "2.0");
    put_value(doc, response, "id", id_value(doc, id));
    put_value(doc, response, "error", error);
    return write_document(doc, response).value_or("");
}

// ---- rpc.discover ----

// The OpenRPC document. load_openrpc sets it, and it stays to the end of the process.
static Doc openrpc_document;

void load_openrpc() {
    Doc document = read_document(openrpc_bytes());
    if (document == nullptr) {
        throw internal_error("schema", "the OpenRPC document of the executable is not JSON");
    }
    openrpc_document = std::move(document);
}

std::string write_openrpc_response(const std::string &id) {
    MutDoc document = new_document();
    yyjson_val *root = yyjson_doc_get_root(openrpc_document.get());
    return result_response(document.get(), id, yyjson_val_mut_copy(document.get(), root));
}

} // namespace json
