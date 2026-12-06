#include "dispatch.hpp"

#include "../testing/test_methods.hpp"

#include "../create.hpp"
#include "../handles.hpp"
#include "../json/decode.hpp"
#include "../json/encode.hpp"
#include "../methods.hpp"
#include "../refusal.hpp"

namespace rpc {

// The JSON-RPC interface as an OpenRPC document: the bytes of openrpc.json. The compiler
// puts the file in the executable (#embed), so the executable and its schema cannot be
// different.
static const char schema_bytes[] = {
#embed "../../openrpc.json"
};

// The OpenRPC document as JSON values. load_schema sets it, and it stays to the end of the
// process.
static JsonDoc schema_document;

void load_schema() {
    schema_document.reset(yyjson_read(schema_bytes, sizeof(schema_bytes), 0));
    if (schema_document == nullptr) {
        throw internal_error("schema", "the OpenRPC document of the executable is not JSON");
    }
}

std::string schema_text() {
    return std::string(schema_bytes, sizeof(schema_bytes));
}

// rpc.discover: the OpenRPC document of this interface.
static yyjson_mut_val *rpc_discover(yyjson_mut_doc *response) {
    yyjson_mut_val *copy =
        yyjson_val_mut_copy(response, yyjson_doc_get_root(schema_document.get()));
    if (copy == nullptr) {
        throw internal_error("out_of_memory", "no memory for the result");
    }
    return copy;
}

// Each branch has the same three steps: decode the parameters, call the method, encode the
// result.
yyjson_mut_val *call_method(const std::string &name, yyjson_val *params, yyjson_mut_doc *response) {
    if (name == "rpc.discover") {
        json::decode_no_params(params);
        return rpc_discover(response);
    }
    if (name == "process.info") {
        json::decode_no_params(params);
        return json::encode_process_info(response, process_info());
    }
    if (name == "response.verify") {
        ResponseVerifyParams decoded = json::decode_response_verify_params(params);
        return json::encode_verified_response(response, response_verify(decoded));
    }
    if (name == "authn_request.decode") {
        AuthnRequestDecodeParams decoded = json::decode_authn_request_decode_params(params);
        return json::encode_decoded_authn_request(response, authn_request_decode(decoded));
    }
    if (name == "logout_request.verify") {
        LogoutRequestVerifyParams decoded = json::decode_logout_request_verify_params(params);
        return json::encode_verified_logout_request(response, logout_request_verify(decoded));
    }
    if (name == "logout_response.verify") {
        LogoutResponseVerifyParams decoded = json::decode_logout_response_verify_params(params);
        return json::encode_verified_logout_response(response, logout_response_verify(decoded));
    }
    if (name == "authn_request.create") {
        AuthnRequestCreateParams decoded = json::decode_authn_request_create_params(params);
        return json::encode_encoded_message(response, authn_request_create(decoded));
    }
    if (name == "response.create") {
        ResponseCreateParams decoded = json::decode_response_create_params(params);
        return json::encode_encoded_message(response, response_create(decoded));
    }
    if (name == "logout_request.create") {
        LogoutRequestCreateParams decoded = json::decode_logout_request_create_params(params);
        return json::encode_encoded_message(response, logout_request_create(decoded));
    }
    if (name == "logout_response.create") {
        LogoutResponseCreateParams decoded = json::decode_logout_response_create_params(params);
        return json::encode_encoded_message(response, logout_response_create(decoded));
    }
    if (name == "metadata.describe") {
        MetadataDescribeParams decoded = json::decode_metadata_describe_params(params);
        return json::encode_metadata_description(response, metadata_describe(decoded));
    }
    if (name == "metadata.self") {
        json::decode_no_params(params);
        return json::encode_self_metadata(response, metadata_self());
    }
    yyjson_mut_val *test_result = call_test_method(name, params, response);
    if (test_result != nullptr) {
        return test_result;
    }
    throw method_not_found();
}

} // namespace rpc
