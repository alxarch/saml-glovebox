// Methods for the tests of the request loop. They are only in build/saml-glovebox-test,
// never in the executable that the image has. src/json/testing.cpp has their JSON.
#include "test_methods.hpp"

#include <chrono>
#include <cstdint>
#include <stdexcept>

#include "../algorithms.hpp"
#include "../build.hpp"
#include "../descriptor_rules.hpp"
#include "../descriptor_xml.hpp"
#include "../json/descriptor.hpp"
#include "../json/testing.hpp"
#include "../limits.hpp"
#include "../profiles/profiles.hpp"
#include "../refusal.hpp"
#include "../verify.hpp"
#include "../xml/xml.hpp"

// test.spin: uses the CPU for `milliseconds` and does not sleep, as a hostile message can
// do. The result is true.
static bool test_spin(const TestSpinParams &params) {
    std::chrono::steady_clock::time_point end =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(params.milliseconds);
    uint64_t count = 0;
    while (std::chrono::steady_clock::now() < end) {
        count = count + 1;
    }
    return count > 0 || params.milliseconds == 0;
}

// test.repeat: the result is `text`, `count` times, as one string. It makes a result of a
// known size.
static std::string test_repeat(const TestRepeatParams &params) {
    std::string result;
    for (int64_t i = 0; i < params.count; i++) {
        result += params.text;
    }
    return result;
}

// test.verify_signatures: verifies a Response of the HTTP-POST binding and gives what the
// verification found: the issuer, the signatures, the removed elements, and the assertions
// that are still in the message. The method response.verify is not in the executable until
// the SAML checks are done: this method is for the tests of the signature rules.
static TestVerifiedSignatures test_verify_signatures(const TestVerifySignaturesParams &params) {
    Expectation expectation;
    expectation.root_names = {"Response"};
    if (params.expected_issuer.has_value()) {
        expectation.expected_issuer = params.expected_issuer.value();
    }
    if (params.policy.has_value()) {
        std::optional<SignaturePolicy> parsed =
            verification_signature_policy_from_text(params.policy.value());
        if (!parsed.has_value()) {
            throw invalid_params("policy", "the signature policy is not known");
        }
        expectation.policy = parsed.value();
    }
    VerifiedMessage message = verify_post_message(params.saml_response, expectation);

    TestVerifiedSignatures result = {
        .issuer = message.issuer,
        .root_signed = message.root_signed,
        .not_decrypted = message.not_decrypted,
        .decrypted = message.decrypted,
        .metadata_path = message.metadata.path,
        .certificates_ignored = message.metadata.certificates_ignored,
    };
    for (const VerifiedSignature &signature : message.signatures) {
        result.signatures.push_back(TestSignature{
            .element = signature.element,
            .id = signature.id,
            .algorithm = std::string(signature_method_uri(signature.algorithm)),
            .digest = std::string(signature.digest.transform(digest_method_uri).value_or("")),
            .certificate_sha256 = signature.certificate_sha256,
        });
    }
    for (const RemovedElement &element : message.removed) {
        result.removed.push_back(TestRemoved{
            .name = element.name,
            .id = element.id,
            .reason = std::string(signature_reason_text(element.reason)),
        });
    }
    // The assertions that are children of the root, with all the text in each one.
    for (xml::Node assertion : top_assertions(message)) {
        result.assertions.push_back(TestAssertion{
            .id = assertion.attr("ID").transform(trim).transform(copy_text).value_or(""),
            .is_signed = has_verified_signature(message, assertion),
            .encrypted = assertion.parent().name() == xml::SAML.EncryptedAssertion,
            .text = assertion.all_text(),
        });
    }
    return result;
}

// The SAML form of a descriptor.
static SamlDescriptor saml_of(const Descriptor &descriptor) {
    switch (protocol_of(descriptor)) {
    case SamlDescriptor::protocol:
        return std::get<SamlDescriptor>(descriptor);
    }
}

// A problem of a descriptor for a result.
static TestProblem test_problem(const DescriptorProblem &problem) {
    return TestProblem{
        .code = problem.code,
        .pointer = problem.pointer,
        .message = problem.message,
    };
}

// test.descriptor: reads the JSON text of a descriptor as the start reads it. The result
// has `problems`, each with `code`, `pointer` and `message`: the error of the decoder, or
// the problems of the rules with a code and of the profile rules. With no error of the
// decoder, `json` is the JSON text that json::encode_descriptor gives for the descriptor.
static TestDescriptorResult test_descriptor(const TestDescriptorParams &params) {
    TestDescriptorResult result;
    try {
        Descriptor decoded = json::decode_descriptor(params.text);
        SamlDescriptor descriptor = saml_of(decoded);
        for (const DescriptorProblem &problem : descriptor_rule_problems(descriptor)) {
            result.problems.push_back(test_problem(problem));
        }
        for (const DescriptorProblem &problem : descriptor_profile_problems(descriptor)) {
            result.problems.push_back(test_problem(problem));
        }
        result.json = json::encode_descriptor(decoded);
    } catch (const DescriptorError &error) {
        result.problems.push_back(test_problem(error.problem));
    }
    return result;
}

// test.descriptor_xml: the md:EntityDescriptor that the process writes for the JSON text of
// a descriptor. `directory` is the directory of the certificate files; `valid_until` is
// optional. The result has `xml`, or `problems` with the error of the decoder or of
// resolve_descriptor.
static TestDescriptorXmlResult test_descriptor_xml(const TestDescriptorXmlParams &params) {
    DescriptorIssuance issuance = {.valid_until = params.valid_until};
    try {
        SamlDescriptor descriptor =
            resolve_descriptor(saml_of(json::decode_descriptor(params.text)), params.directory);
        return TestDescriptorXmlResult{
            .xml = serialize(write_descriptor(descriptor, issuance).get()),
        };
    } catch (const DescriptorError &error) {
        return TestDescriptorXmlResult{
            .problems = std::vector<TestProblem>{test_problem(error.problem)},
        };
    }
}

// test.descriptor_read: the strict reader of the descriptor. `xml` is an
// md:EntityDescriptor and `conforms_to` the list of profiles that the XML does not have.
// The result has `json`, the JSON text of the descriptor, and `issuance` (`valid_until`,
// `cache_duration`, `id`, `signed_root`); or `problems` with the error of the reader.
static TestDescriptorReadResult test_descriptor_read(const TestDescriptorReadParams &params) {
    std::vector<profiles::Profile> conforms_to;
    for (const std::string &name : params.conforms_to) {
        std::optional<profiles::Profile> profile = profiles::from_text(name);
        if (!profile.has_value()) {
            throw invalid_params("conforms_to", "a profile is not known");
        }
        conforms_to.push_back(profile.value());
    }
    try {
        xml::Doc document = xml::parse(params.xml, MAX_METADATA_BYTES);
        ReadDescriptor read = read_descriptor(xml::root_of(document.get()), conforms_to);
        return TestDescriptorReadResult{
            .json = json::encode_descriptor(Descriptor{read.descriptor}),
            .issuance =
                TestIssuance{
                    .valid_until = read.issuance.valid_until,
                    .cache_duration = read.issuance.cache_duration,
                    .id = read.issuance.id,
                    .signed_root = read.issuance.signed_root,
                },
        };
    } catch (const DescriptorError &error) {
        return TestDescriptorReadResult{
            .problems = std::vector<TestProblem>{test_problem(error.problem)},
        };
    }
}

std::optional<std::string> call_test_method(const std::string &name, const std::string &line,
                                            const std::string &id) {
    if (name == "test.throw") {
        // The request loop must stop the process with EXIT_UNEXPECTED: an exception that
        // is not a Refusal leaves the state of the process unknown.
        throw std::runtime_error("a test exception");
    }
    if (name == "test.spin") {
        return json::encode_test_flag(id, test_spin(json::decode_test_spin_params(line)));
    }
    if (name == "test.repeat") {
        return json::encode_test_text(id, test_repeat(json::decode_test_repeat_params(line)));
    }
    if (name == "test.verify_signatures") {
        TestVerifySignaturesParams params = json::decode_test_verify_signatures_params(line);
        return json::encode_test_verified_signatures(id, test_verify_signatures(params));
    }
    if (name == "test.descriptor") {
        TestDescriptorParams params = json::decode_test_descriptor_params(line);
        return json::encode_test_descriptor(id, test_descriptor(params));
    }
    if (name == "test.descriptor_xml") {
        TestDescriptorXmlParams params = json::decode_test_descriptor_xml_params(line);
        return json::encode_test_descriptor_xml(id, test_descriptor_xml(params));
    }
    if (name == "test.descriptor_read") {
        TestDescriptorReadParams params = json::decode_test_descriptor_read_params(line);
        return json::encode_test_descriptor_read(id, test_descriptor_read(params));
    }
    return std::nullopt;
}

bool test_clock_permitted() {
    return true;
}
