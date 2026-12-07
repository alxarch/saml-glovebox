// The JSON of the test methods (src/testing/test_methods.cpp), which only build/saml-glovebox-test
// has. The functions are as those of decode.hpp and encode.hpp.
#pragma once

#include <string>

#include "../testing/test_types.hpp"

namespace json {

TestSpinParams decode_test_spin_params(const std::string &line);
TestRepeatParams decode_test_repeat_params(const std::string &line);
TestVerifySignaturesParams decode_test_verify_signatures_params(const std::string &line);
TestDescriptorParams decode_test_descriptor_params(const std::string &line);
TestDescriptorXmlParams decode_test_descriptor_xml_params(const std::string &line);
TestDescriptorReadParams decode_test_descriptor_read_params(const std::string &line);

// The response line with a result that is true or false, or text.
std::string encode_test_flag(const std::string &id, bool flag);
std::string encode_test_text(const std::string &id, const std::string &text);
std::string encode_test_verified_signatures(const std::string &id,
                                            const TestVerifiedSignatures &result);
std::string encode_test_descriptor(const std::string &id, const TestDescriptorResult &result);
std::string encode_test_descriptor_xml(const std::string &id,
                                       const TestDescriptorXmlResult &result);
std::string encode_test_descriptor_read(const std::string &id,
                                        const TestDescriptorReadResult &result);

} // namespace json
