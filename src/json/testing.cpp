// The JSON of the test methods (testing.hpp). The members have the names of the structs
// of test_types.hpp, but for `signed`, a keyword of the tests.
#include "testing.hpp"

#include <optional>
#include <string>
#include <vector>

#include "params.hpp"
#include "yy.hpp"

namespace json {

// ---- The parameters ----

TestSpinParams decode_test_spin_params(const std::string &line) {
    Params params = read_params(line);
    TestSpinParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("milliseconds")) {
            result.milliseconds = expect_integer(members.value, members.name, 0, 60000);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("milliseconds");
    return result;
}

TestRepeatParams decode_test_repeat_params(const std::string &line) {
    Params params = read_params(line);
    TestRepeatParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("text")) {
            result.text = expect_any_text(members.value, members.name);
        } else if (members.take("count")) {
            result.count = expect_integer(members.value, members.name, 0, 100000000);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("text");
    members.expect("count");
    return result;
}

TestVerifySignaturesParams decode_test_verify_signatures_params(const std::string &line) {
    Params params = read_params(line);
    TestVerifySignaturesParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("saml_response")) {
            result.saml_response = expect_any_text(members.value, members.name);
        } else if (members.take("expected_issuer")) {
            result.expected_issuer = expect_any_text(members.value, members.name);
        } else if (members.take("policy")) {
            result.policy = expect_any_text(members.value, members.name);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("saml_response");
    return result;
}

TestDescriptorParams decode_test_descriptor_params(const std::string &line) {
    Params params = read_params(line);
    TestDescriptorParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("text")) {
            result.text = expect_any_text(members.value, members.name);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("text");
    return result;
}

TestDescriptorXmlParams decode_test_descriptor_xml_params(const std::string &line) {
    Params params = read_params(line);
    TestDescriptorXmlParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("text")) {
            result.text = expect_any_text(members.value, members.name);
        } else if (members.take("directory")) {
            result.directory = expect_any_text(members.value, members.name);
        } else if (members.take("valid_until")) {
            result.valid_until = expect_text(members.value, members.name, 64);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("text");
    members.expect("directory");
    return result;
}

TestDescriptorReadParams decode_test_descriptor_read_params(const std::string &line) {
    Params params = read_params(line);
    TestDescriptorReadParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("xml")) {
            result.xml = expect_any_text(members.value, members.name);
        } else if (members.take("conforms_to")) {
            result.conforms_to = expect_texts(members.value, members.name, 64);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("xml");
    return result;
}

// ---- The results ----

std::string encode_test_flag(const std::string &id, bool flag) {
    MutDoc doc = new_document();
    return result_response(doc.get(), id, yyjson_mut_bool(doc.get(), flag));
}

std::string encode_test_text(const std::string &id, const std::string &text) {
    MutDoc doc = new_document();
    return result_response(doc.get(), id, text_value(doc.get(), text));
}

static yyjson_mut_val *signatures_value(yyjson_mut_doc *doc,
                                        const std::vector<TestSignature> &signatures) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const TestSignature &signature : signatures) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, object, "element", signature.element);
        put_text(doc, object, "id", signature.id);
        put_text(doc, object, "algorithm", signature.algorithm);
        put_text(doc, object, "digest", signature.digest);
        put_text(doc, object, "certificate_sha256", signature.certificate_sha256);
    }
    return array;
}

static yyjson_mut_val *removed_value(yyjson_mut_doc *doc, const std::vector<TestRemoved> &removed) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const TestRemoved &element : removed) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, object, "name", element.name);
        put_text(doc, object, "id", element.id);
        put_text(doc, object, "reason", element.reason);
    }
    return array;
}

static yyjson_mut_val *assertions_value(yyjson_mut_doc *doc,
                                        const std::vector<TestAssertion> &assertions) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const TestAssertion &assertion : assertions) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, object, "id", assertion.id);
        put_bool(doc, object, "signed", assertion.is_signed);
        put_bool(doc, object, "encrypted", assertion.encrypted);
        put_text(doc, object, "text", assertion.text);
    }
    return array;
}

static yyjson_mut_val *problems_value(yyjson_mut_doc *doc,
                                      const std::vector<TestProblem> &problems) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const TestProblem &problem : problems) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, object, "code", problem.code);
        put_text(doc, object, "pointer", problem.pointer);
        put_text(doc, object, "message", problem.message);
    }
    return array;
}

static yyjson_mut_val *issuance_value(yyjson_mut_doc *doc, const TestIssuance &issuance) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "valid_until", issuance.valid_until);
    put_optional_text(doc, object, "cache_duration", issuance.cache_duration);
    put_optional_text(doc, object, "id", issuance.id);
    put_bool(doc, object, "signed_root", issuance.signed_root);
    return object;
}

std::string encode_test_verified_signatures(const std::string &id,
                                            const TestVerifiedSignatures &result) {
    MutDoc owner = new_document();
    yyjson_mut_doc *doc = owner.get();
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "issuer", result.issuer);
    put_bool(doc, object, "root_signed", result.root_signed);
    put_integer(doc, object, "not_decrypted", result.not_decrypted);
    put_integer(doc, object, "decrypted", result.decrypted);
    put_text(doc, object, "metadata_path", result.metadata_path);
    yyjson_mut_obj_add_uint(doc, object, "certificates_ignored", result.certificates_ignored);
    put_value(doc, object, "signatures", signatures_value(doc, result.signatures));
    put_value(doc, object, "removed", removed_value(doc, result.removed));
    put_value(doc, object, "assertions", assertions_value(doc, result.assertions));
    return result_response(doc, id, object);
}

std::string encode_test_descriptor(const std::string &id, const TestDescriptorResult &result) {
    MutDoc owner = new_document();
    yyjson_mut_doc *doc = owner.get();
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_value(doc, object, "problems", problems_value(doc, result.problems));
    put_optional_text(doc, object, "json", result.json);
    return result_response(doc, id, object);
}

std::string encode_test_descriptor_xml(const std::string &id,
                                       const TestDescriptorXmlResult &result) {
    MutDoc owner = new_document();
    yyjson_mut_doc *doc = owner.get();
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "xml", result.xml);
    if (result.problems.has_value()) {
        put_value(doc, object, "problems", problems_value(doc, result.problems.value()));
    }
    return result_response(doc, id, object);
}

std::string encode_test_descriptor_read(const std::string &id,
                                        const TestDescriptorReadResult &result) {
    MutDoc owner = new_document();
    yyjson_mut_doc *doc = owner.get();
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "json", result.json);
    if (result.issuance.has_value()) {
        put_value(doc, object, "issuance", issuance_value(doc, result.issuance.value()));
    }
    if (result.problems.has_value()) {
        put_value(doc, object, "problems", problems_value(doc, result.problems.value()));
    }
    return result_response(doc, id, object);
}

} // namespace json
