#include "rpc.hpp"

#include <cstdint>
#include <exception>

#include <unistd.h>

#include "../handles.hpp"
#include "../limits.hpp"
#include "../refusal.hpp"
#include "dispatch.hpp"

namespace rpc {

// The deepest level of arrays and objects in JSON text: 1 for `{}`, 2 for `{"a": []}`.
// It reads the bytes and builds nothing, so it is safe for text of each depth. Brackets in
// a JSON string do not count.
static size_t json_depth(const std::string &text) {
    size_t depth = 0;
    size_t deepest = 0;
    bool in_string = false;
    bool escaped = false;
    for (char character : text) {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (character == '\\') {
                escaped = true;
            } else if (character == '"') {
                in_string = false;
            }
        } else if (character == '"') {
            in_string = true;
        } else if (character == '{' || character == '[') {
            depth = depth + 1;
            if (depth > deepest) {
                deepest = depth;
            }
        } else if ((character == '}' || character == ']') && depth > 0) {
            depth = depth - 1;
        }
    }
    return deepest;
}

// A JSON value as JSON text.
static std::string json_text(yyjson_val *value) {
    MallocText text(yyjson_val_write(value, 0, nullptr));
    if (text == nullptr) {
        return "";
    }
    return text.get();
}

// A response document as one line of JSON text. Returns "" if it cannot be written.
static std::string response_text(yyjson_mut_doc *document) {
    size_t size = 0;
    MallocText text(yyjson_mut_write(document, 0, &size));
    if (text == nullptr) {
        return "";
    }
    return std::string(text.get(), size);
}

// A new response object in `document`: {"jsonrpc": "2.0", "id": ID}. `id` is the ID of the
// request, or nullptr for the ID `null`.
static yyjson_mut_val *new_response(yyjson_mut_doc *document, yyjson_val *id) {
    yyjson_mut_val *response = yyjson_mut_obj(document);
    yyjson_mut_doc_set_root(document, response);
    yyjson_mut_obj_add_str(document, response, "jsonrpc", "2.0");
    if (id == nullptr) {
        yyjson_mut_obj_add_null(document, response, "id");
    } else {
        yyjson_mut_obj_add_val(document, response, "id", yyjson_val_mut_copy(document, id));
    }
    return response;
}

// The response line for an error.
static std::string error_response(yyjson_val *id, const Refusal &refusal) {
    JsonMutDoc document(yyjson_mut_doc_new(nullptr));
    yyjson_mut_val *response = new_response(document.get(), id);
    yyjson_mut_val *error = yyjson_mut_obj_add_obj(document.get(), response, "error");
    yyjson_mut_obj_add_int(document.get(), error, "code", refusal.code);
    yyjson_mut_obj_add_strcpy(document.get(), error, "message", refusal.message.c_str());
    yyjson_mut_val *data = yyjson_mut_obj_add_obj(document.get(), error, "data");
    yyjson_mut_obj_add_strcpy(document.get(), data, "reason", refusal.reason.c_str());
    yyjson_mut_obj_add_strcpy(document.get(), data, "detail", refusal.detail.c_str());
    if (refusal.rule.has_value()) {
        yyjson_mut_obj_add_strcpy(document.get(), data, "rule", refusal.rule.value().c_str());
    }
    if (const MetadataErrorData *metadata = std::get_if<MetadataErrorData>(&refusal.data)) {
        if (!metadata->cause.empty()) {
            yyjson_mut_obj_add_strcpy(document.get(), data, "cause", metadata->cause.c_str());
        }
        if (!metadata->entity.empty()) {
            yyjson_mut_obj_add_strncpy(document.get(), data, "entity", metadata->entity.data(),
                                       metadata->entity.size());
        }
        if (!metadata->path.empty()) {
            yyjson_mut_obj_add_strcpy(document.get(), data, "path", metadata->path.c_str());
        }
    } else if (const ConditionErrorData *condition =
                   std::get_if<ConditionErrorData>(&refusal.data)) {
        if (!condition->check.empty()) {
            yyjson_mut_obj_add_strcpy(document.get(), data, "check", condition->check.c_str());
        }
    } else if (const IssuerErrorData *issuer = std::get_if<IssuerErrorData>(&refusal.data)) {
        if (!issuer->entity.empty()) {
            yyjson_mut_obj_add_strncpy(document.get(), data, "entity", issuer->entity.data(),
                                       issuer->entity.size());
        }
    }
    return response_text(document.get());
}

// The parts of a request object that passed the checks of JSON-RPC 2.0.
struct Request {
    yyjson_val *id = nullptr;
    std::string method;
    // The `params` object, or nullptr if the request has none.
    yyjson_val *params = nullptr;
};

// The ID of a request object if it is one that a response can have: text or a number.
// Returns nullptr for no ID and for each other type.
static yyjson_val *usable_id(yyjson_val *root) {
    yyjson_val *id = yyjson_obj_get(root, "id");
    if (id != nullptr && (yyjson_is_str(id) || yyjson_is_num(id))) {
        return id;
    }
    return nullptr;
}

// Checks that `root` is a JSON-RPC 2.0 request object and returns its parts. Throws a
// Refusal if it is not. SPECIFICATION.md, section 4.2, has the rules.
static Request read_request(yyjson_val *root) {
    if (yyjson_is_arr(root)) {
        throw invalid_request("batch", "a batch of requests is not permitted");
    }
    if (!yyjson_is_obj(root)) {
        throw invalid_request("not_an_object", "a request must be a JSON object");
    }

    // Each member must be one of the four that a request has.
    yyjson_obj_iter members = yyjson_obj_iter_with(root);
    for (;;) {
        yyjson_val *key = yyjson_obj_iter_next(&members);
        if (key == nullptr) {
            break;
        }
        std::string name(yyjson_get_str(key), yyjson_get_len(key));
        if (name != "jsonrpc" && name != "id" && name != "method" && name != "params") {
            throw invalid_request("unknown_member",
                                  "a request has only jsonrpc, id, method, params");
        }
    }

    yyjson_val *version = yyjson_obj_get(root, "jsonrpc");
    if (version == nullptr || !yyjson_equals_str(version, "2.0")) {
        throw invalid_request("version", "jsonrpc must be \"2.0\"");
    }

    Request request;
    request.id = usable_id(root);
    if (request.id == nullptr) {
        // JSON-RPC gives no answer to a request with no ID. Here each line gets an answer,
        // so the caller cannot wait for one that does not come.
        throw invalid_request("id", "a request must have an id that is text or a number");
    }

    yyjson_val *method = yyjson_obj_get(root, "method");
    if (method == nullptr || !yyjson_is_str(method)) {
        throw invalid_request("method", "method must be text");
    }
    request.method = std::string(yyjson_get_str(method), yyjson_get_len(method));

    request.params = yyjson_obj_get(root, "params");
    if (request.params != nullptr && !yyjson_is_obj(request.params)) {
        throw invalid_params("not_an_object", "params must be an object: parameters are by name");
    }
    return request;
}

Handled handle_line(const std::string &line) {
    Handled handled;
    // The request document must stay until the response is written: `id` and `params`
    // point into it.
    JsonDoc request_document;
    yyjson_val *id = nullptr;

    try {
        if (json_depth(line) > MAX_JSON_DEPTH) {
            throw limit_error("json_depth", "the JSON of the request has too many levels");
        }
        // yyjson refuses text that is not UTF-8, and JSON that is not standard.
        request_document.reset(yyjson_read(line.data(), line.size(), 0));
        if (request_document == nullptr) {
            throw parse_error("not_json", "the line is not JSON");
        }
        yyjson_val *root = yyjson_doc_get_root(request_document.get());

        // The response to a bad request has the ID of the request if it has one.
        if (yyjson_is_obj(root)) {
            id = usable_id(root);
        }
        if (id != nullptr) {
            handled.id = json_text(id);
        }

        Request request = read_request(root);
        handled.method = request.method;

        JsonMutDoc response_document(yyjson_mut_doc_new(nullptr));
        yyjson_mut_val *response = new_response(response_document.get(), request.id);
        yyjson_mut_val *result =
            call_method(request.method, request.params, response_document.get());
        yyjson_mut_obj_add_val(response_document.get(), response, "result", result);

        handled.response = response_text(response_document.get());
        if (handled.response.empty()) {
            throw internal_error("response", "the response cannot be written as JSON");
        }
        if (handled.response.size() > MAX_RESPONSE_BYTES) {
            throw limit_error("response_too_large", "the response is too large");
        }
        return handled;
    } catch (const Refusal &refusal) {
        handled.code = refusal.code;
        handled.response = error_response(id, refusal);
    } catch (...) {
        // An exception that is not a Refusal: the state of the process after it is not
        // known, as after a time limit. Do not answer and do not serve the next request;
        // the caller sees the exit status and starts a new process. SPECIFICATION.md,
        // section 4.4.
        _exit(EXIT_UNEXPECTED);
    }
    return handled;
}

Handled handle_too_long_line() {
    Refusal refusal = limit_error("request_too_large", "the request line is too long");
    Handled handled = {
        .response = error_response(nullptr, refusal),
        .code = refusal.code,
    };
    return handled;
}

} // namespace rpc
