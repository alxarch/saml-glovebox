// The JSON of the test methods with reflect-cpp (testing.hpp). The structs of
// test_types.hpp have the names of the JSON, but for `signed`, a keyword of the tests.
#include "testing.hpp"

#include <optional>
#include <string>
#include <vector>

#include "params_reflect.hpp"
#include "response.hpp"

namespace json {

// ---- The parameters ----

struct TestSpinParamsJson {
    ParamInteger<0, 60000> milliseconds;
};

struct TestRepeatParamsJson {
    std::string text;
    ParamInteger<0, 100000000> count;
};

struct TestVerifySignaturesParamsJson {
    std::string saml_response;
    std::optional<std::string> expected_issuer;
    std::optional<std::string> policy;
};

struct TestDescriptorParamsJson {
    std::string text;
};

struct TestDescriptorXmlParamsJson {
    std::string text;
    std::string directory;
    std::optional<ParamText<1, 64>> valid_until;
};

struct TestDescriptorReadParamsJson {
    std::string xml;
    std::optional<std::vector<ParamText<1, 64>>> conforms_to;
};

TestSpinParams decode_test_spin_params(const std::string &line) {
    TestSpinParamsJson params = read_params<TestSpinParamsJson>(line);
    return TestSpinParams{.milliseconds = params.milliseconds.number};
}

TestRepeatParams decode_test_repeat_params(const std::string &line) {
    TestRepeatParamsJson params = read_params<TestRepeatParamsJson>(line);
    return TestRepeatParams{.text = params.text, .count = params.count.number};
}

TestVerifySignaturesParams decode_test_verify_signatures_params(const std::string &line) {
    TestVerifySignaturesParamsJson params = read_params<TestVerifySignaturesParamsJson>(line);
    return TestVerifySignaturesParams{
        .saml_response = params.saml_response,
        .expected_issuer = params.expected_issuer,
        .policy = params.policy,
    };
}

TestDescriptorParams decode_test_descriptor_params(const std::string &line) {
    return TestDescriptorParams{.text = read_params<TestDescriptorParamsJson>(line).text};
}

TestDescriptorXmlParams decode_test_descriptor_xml_params(const std::string &line) {
    TestDescriptorXmlParamsJson params = read_params<TestDescriptorXmlParamsJson>(line);
    return TestDescriptorXmlParams{
        .text = params.text,
        .directory = params.directory,
        .valid_until = text_of(params.valid_until),
    };
}

TestDescriptorReadParams decode_test_descriptor_read_params(const std::string &line) {
    TestDescriptorReadParamsJson params = read_params<TestDescriptorReadParamsJson>(line);
    return TestDescriptorReadParams{.xml = params.xml, .conforms_to = texts_of(params.conforms_to)};
}

// ---- The results ----

struct TestAssertionJson {
    std::string id;
    rfl::Rename<"signed", bool> is_signed;
    bool encrypted = false;
    std::string text;
};

struct TestVerifiedSignaturesJson {
    std::string issuer;
    bool root_signed = false;
    int64_t not_decrypted = 0;
    int64_t decrypted = 0;
    std::string metadata_path;
    size_t certificates_ignored = 0;
    std::vector<TestSignature> signatures;
    std::vector<TestRemoved> removed;
    std::vector<TestAssertionJson> assertions;
};

std::string encode_test_flag(const std::string &id, bool flag) {
    return write_result_response(id, flag);
}

std::string encode_test_text(const std::string &id, const std::string &text) {
    return write_result_response(id, text);
}

std::string encode_test_verified_signatures(const std::string &id,
                                            const TestVerifiedSignatures &result) {
    TestVerifiedSignaturesJson value = {
        .issuer = result.issuer,
        .root_signed = result.root_signed,
        .not_decrypted = result.not_decrypted,
        .decrypted = result.decrypted,
        .metadata_path = result.metadata_path,
        .certificates_ignored = result.certificates_ignored,
        .signatures = result.signatures,
        .removed = result.removed,
    };
    for (const TestAssertion &assertion : result.assertions) {
        value.assertions.push_back(TestAssertionJson{
            .id = assertion.id,
            .is_signed = assertion.is_signed,
            .encrypted = assertion.encrypted,
            .text = assertion.text,
        });
    }
    return write_result_response(id, value);
}

std::string encode_test_descriptor(const std::string &id, const TestDescriptorResult &result) {
    return write_result_response(id, result);
}

std::string encode_test_descriptor_xml(const std::string &id,
                                       const TestDescriptorXmlResult &result) {
    return write_result_response(id, result);
}

std::string encode_test_descriptor_read(const std::string &id,
                                        const TestDescriptorReadResult &result) {
    return write_result_response(id, result);
}

} // namespace json
