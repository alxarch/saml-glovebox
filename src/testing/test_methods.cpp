// Methods for the tests of the request loop. They are only in build/saml-glovebox-test,
// never in the executable that the image has.
#include "test_methods.hpp"

#include <chrono>
#include <cstdint>
#include <stdexcept>

#include "../algorithms.hpp"
#include "../descriptor_rules.hpp"
#include "../json/descriptor.hpp"
#include "../json/params.hpp"
#include "../refusal.hpp"
#include "../verify.hpp"
#include "../xml/xml.hpp"

// test.spin: uses the CPU for `milliseconds` and does not sleep, as a hostile message can
// do. The result is true.
static yyjson_mut_val *test_spin(yyjson_val *params, yyjson_mut_doc *response) {
    json::allow_params(params, {"milliseconds"});
    int64_t milliseconds = json::require_integer(params, "milliseconds", 0, 60000);
    std::chrono::steady_clock::time_point end =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
    uint64_t count = 0;
    while (std::chrono::steady_clock::now() < end) {
        count = count + 1;
    }
    return yyjson_mut_bool(response, count > 0 || milliseconds == 0);
}

// test.repeat: the result is `text`, `count` times, as one string. It makes a result of a
// known size.
static yyjson_mut_val *test_repeat(yyjson_val *params, yyjson_mut_doc *response) {
    json::allow_params(params, {"text", "count"});
    std::string text = json::require_text(params, "text");
    int64_t count = json::require_integer(params, "count", 0, 100000000);
    std::string result;
    for (int64_t i = 0; i < count; i++) {
        result += text;
    }
    yyjson_mut_val *value = yyjson_mut_strncpy(response, result.data(), result.size());
    if (value == nullptr) {
        throw internal_error("out_of_memory", "no memory for the result");
    }
    return value;
}

// test.verify_signatures: verifies a Response of the HTTP-POST binding and gives what the
// verification found: the issuer, the signatures, the removed elements, and the assertions
// that are still in the message. The method response.verify is not in the executable until
// the SAML checks are done: this method is for the tests of the signature rules.
static yyjson_mut_val *test_verify_signatures(yyjson_val *params, yyjson_mut_doc *response) {
    json::allow_params(params, {"saml_response", "expected_issuer", "policy"});
    Expectation expectation;
    expectation.root_names = {"Response"};
    if (yyjson_obj_get(params, "expected_issuer") != nullptr) {
        expectation.expected_issuer = json::require_text(params, "expected_issuer");
    }
    if (yyjson_obj_get(params, "policy") != nullptr) {
        std::string policy = json::require_text(params, "policy");
        std::optional<SignaturePolicy> parsed = verification_signature_policy_from_text(policy);
        if (!parsed.has_value()) {
            throw invalid_params("policy", "the signature policy is not known");
        }
        expectation.policy = parsed.value();
    }
    VerifiedMessage message =
        verify_post_message(json::require_text(params, "saml_response"), expectation);

    yyjson_mut_val *result = yyjson_mut_obj(response);
    yyjson_mut_obj_add_strncpy(response, result, "issuer", message.issuer.data(),
                               message.issuer.size());
    yyjson_mut_obj_add_bool(response, result, "root_signed", message.root_signed);
    yyjson_mut_obj_add_int(response, result, "not_decrypted", message.not_decrypted);
    yyjson_mut_obj_add_int(response, result, "decrypted", message.decrypted);
    yyjson_mut_obj_add_strcpy(response, result, "metadata_path", message.metadata.path.c_str());
    yyjson_mut_obj_add_uint(response, result, "certificates_ignored",
                            message.metadata.certificates_ignored);

    yyjson_mut_val *signatures = yyjson_mut_obj_add_arr(response, result, "signatures");
    for (const VerifiedSignature &signature : message.signatures) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(response, signatures);
        yyjson_mut_obj_add_strcpy(response, item, "element", signature.element.c_str());
        yyjson_mut_obj_add_strcpy(response, item, "id", signature.id.c_str());
        yyjson_mut_obj_add_strcpy(response, item, "algorithm",
                                  std::string(signature_method_uri(signature.algorithm)).c_str());
        yyjson_mut_obj_add_strcpy(
            response, item, "digest",
            std::string(signature.digest.transform(digest_method_uri).value_or("")).c_str());
        yyjson_mut_obj_add_strcpy(response, item, "certificate_sha256",
                                  signature.certificate_sha256.c_str());
    }
    yyjson_mut_val *removed = yyjson_mut_obj_add_arr(response, result, "removed");
    for (const RemovedElement &element : message.removed) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(response, removed);
        yyjson_mut_obj_add_strcpy(response, item, "name", element.name.c_str());
        yyjson_mut_obj_add_strcpy(response, item, "id", element.id.c_str());
        yyjson_mut_obj_add_strcpy(response, item, "reason",
                                  std::string(signature_reason_text(element.reason)).c_str());
    }
    // The assertions that are children of the root, with all the text in each one.
    yyjson_mut_val *assertions = yyjson_mut_obj_add_arr(response, result, "assertions");
    for (xml::Node assertion : top_assertions(message)) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(response, assertions);
        yyjson_mut_obj_add_strcpy(
            response, item, "id",
            assertion.attr("ID").transform(trim).transform(copy_text).value_or("").c_str());
        yyjson_mut_obj_add_bool(response, item, "signed",
                                has_verified_signature(message, assertion));
        yyjson_mut_obj_add_bool(response, item, "encrypted",
                                assertion.parent().name() == xml::SAML.EncryptedAssertion);
        yyjson_mut_obj_add_strcpy(response, item, "text", assertion.all_text().c_str());
    }
    return result;
}

// test.descriptor: reads the JSON text of a descriptor as the start reads it. The result
// has `problems`, each with `code`, `pointer` and `message`: the error of the decoder, or
// the problems of the rules with a code and of the profile rules. With no error of the
// decoder, `json` is the JSON text that json::encode_descriptor gives for the descriptor.
static yyjson_mut_val *test_descriptor(yyjson_val *params, yyjson_mut_doc *response) {
    json::allow_params(params, {"text"});
    std::string text = json::require_text(params, "text");
    std::vector<DescriptorProblem> problems;
    std::optional<std::string> encoded;
    try {
        SamlDescriptor descriptor = json::decode_descriptor(text);
        problems = descriptor_rule_problems(descriptor);
        for (const DescriptorProblem &problem : descriptor_profile_problems(descriptor)) {
            problems.push_back(problem);
        }
        encoded = json::encode_descriptor(descriptor);
    } catch (const DescriptorError &error) {
        problems.push_back(error.problem);
    }
    yyjson_mut_val *result = yyjson_mut_obj(response);
    yyjson_mut_val *list = yyjson_mut_obj_add_arr(response, result, "problems");
    for (const DescriptorProblem &problem : problems) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(response, list);
        yyjson_mut_obj_add_strncpy(response, item, "code", problem.code.data(),
                                   problem.code.size());
        yyjson_mut_obj_add_strncpy(response, item, "pointer", problem.pointer.data(),
                                   problem.pointer.size());
        yyjson_mut_obj_add_strncpy(response, item, "message", problem.message.data(),
                                   problem.message.size());
    }
    if (encoded.has_value()) {
        yyjson_mut_obj_add_strncpy(response, result, "json", encoded.value().data(),
                                   encoded.value().size());
    }
    return result;
}

yyjson_mut_val *call_test_method(const std::string &name, yyjson_val *params,
                                 yyjson_mut_doc *response) {
    if (name == "test.throw") {
        // The request loop must stop the process with EXIT_UNEXPECTED: an exception that
        // is not a Refusal leaves the state of the process unknown.
        throw std::runtime_error("a test exception");
    }
    if (name == "test.spin") {
        return test_spin(params, response);
    }
    if (name == "test.repeat") {
        return test_repeat(params, response);
    }
    if (name == "test.verify_signatures") {
        return test_verify_signatures(params, response);
    }
    if (name == "test.descriptor") {
        return test_descriptor(params, response);
    }
    return nullptr;
}
