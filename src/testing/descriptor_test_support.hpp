// The helpers that the C++ descriptor tests of the JSON and the XML share.
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "../descriptor_model.hpp"
#include "../descriptor_xml.hpp"
#include "../profiles/profiles.hpp"

// The code of the error for a JSON text, or "" if the decoder accepts it.
std::string decode_error_code(const std::string &text);
// The codes of the rules that a descriptor breaks.
std::vector<std::string> rule_problem_codes(const std::string &text);
SamlDescriptor saml_of(const Descriptor &descriptor);
ReadDescriptor read_xml(const std::string &text, const std::vector<profiles::Profile> &profiles);
// The code of the error for an XML text, or "" if the reader accepts it.
std::string xml_error_code(const std::string &text, const std::vector<profiles::Profile> &profiles);
std::string written_xml(const SamlDescriptor &descriptor, const DescriptorIssuance &issuance);

struct ValidFixture {
    std::string_view name;
    const char *json;
    std::vector<profiles::Profile> profiles;
};
