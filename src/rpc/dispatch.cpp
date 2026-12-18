#include "dispatch.hpp"

#include <optional>

#include "../testing/test_methods.hpp"

#include "../create.hpp"
#include "../embedded.hpp"
#include "../json/decode.hpp"
#include "../json/encode.hpp"
#include "../json/publication.hpp"
#include "../metadata_description.hpp"
#include "../methods.hpp"
#include "../mode.hpp"
#include "../process.hpp"
#include "../publication.hpp"
#include "../refusal.hpp"
#include "../times.hpp"

namespace rpc {

// The creation context of one request of a create method.
static CreationContext creation_context() {
    return make_creation_context(now_seconds());
}

void load_schema() {
    json::load_openrpc();
}

std::string schema_text() {
    return std::string(openrpc_bytes());
}

// Each branch has the same three steps: decode the parameters, call the method, encode the
// result.
std::string call_method(const json::Request &request, const std::string &line, Mode mode) {
    const std::string &name = request.method;
    const std::string &id = request.id;
    // The private hooks of the unit-test build: the production build has none.
    std::optional<std::string> test_response = call_test_method(name, line, id);
    if (test_response.has_value()) {
        return test_response.value();
    }
    // The allowlist of the mode, before the parameters are read: a method that the mode
    // does not have, also metadata.sign with no self_metadata setting, is method_not_found.
    if (!mode_has_method(mode, name, self_metadata_enabled())) {
        throw Refusal{
            .reason = ErrorReason::METHOD_NOT_FOUND,
            .detail = ErrorDetail::METHOD_NOT_FOUND,
            .message = "the method does not exist",
        };
    }
    if (name == "rpc.discover") {
        json::decode_no_params(line);
        return json::write_openrpc_response(id, mode, self_metadata_enabled());
    }
    if (name == "process.describe") {
        json::decode_no_params(line);
        return json::encode_process_info(id, process_info());
    }
    if (name == "response.verify") {
        ResponseVerifyParams decoded = json::decode_response_verify_params(line);
        return json::encode_verified_response(id, response_verify(decoded));
    }
    if (name == "authn_request.decode") {
        AuthnRequestDecodeParams decoded = json::decode_authn_request_decode_params(line);
        return json::encode_decoded_authn_request(id, authn_request_decode(decoded));
    }
    if (name == "logout_request.verify") {
        LogoutRequestVerifyParams decoded = json::decode_logout_request_verify_params(line);
        return json::encode_verified_logout_request(id, logout_request_verify(decoded));
    }
    if (name == "logout_response.verify") {
        LogoutResponseVerifyParams decoded = json::decode_logout_response_verify_params(line);
        return json::encode_verified_logout_response(id, logout_response_verify(decoded));
    }
    if (name == "authn_request.create") {
        AuthnRequestCreateParams decoded = json::decode_authn_request_create_params(line);
        return json::encode_encoded_message(id, authn_request_create(decoded, creation_context()));
    }
    if (name == "response.create") {
        ResponseCreateParams decoded = json::decode_response_create_params(line);
        return json::encode_encoded_message(id, response_create(decoded, creation_context()));
    }
    if (name == "logout_request.create") {
        LogoutRequestCreateParams decoded = json::decode_logout_request_create_params(line);
        return json::encode_encoded_message(id, logout_request_create(decoded, creation_context()));
    }
    if (name == "logout_response.create") {
        LogoutResponseCreateParams decoded = json::decode_logout_response_create_params(line);
        return json::encode_encoded_message(id,
                                            logout_response_create(decoded, creation_context()));
    }
    if (name == "metadata.describe") {
        MetadataDescribeParams decoded = json::decode_metadata_describe_params(line);
        return json::encode_metadata_description(id, metadata_describe(decoded));
    }
    if (name == "metadata.sign") {
        json::decode_no_params(line);
        return json::encode_self_metadata(id, metadata_self());
    }
    if (name == "feed.verify") {
        FeedVerifyParams decoded = json::decode_feed_verify_params(line);
        return json::encode_feed_verify_result(id,
                                               feed_verify_method(decoded, make_feed_context()));
    }
    if (name == "descriptor.sign") {
        DescriptorSignParams decoded = json::decode_descriptor_sign_params(line);
        return json::encode_descriptor_sign_result(
            id, descriptor_sign_method(decoded, make_publish_context()));
    }
    throw Refusal{
        .reason = ErrorReason::METHOD_NOT_FOUND,
        .detail = ErrorDetail::METHOD_NOT_FOUND,
        .message = "the method does not exist",
    };
}

} // namespace rpc
