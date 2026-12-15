// The helpers that the C++ descriptor tests of the JSON and the XML share.
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "../descriptor_model.hpp"
#include "../descriptor_xml.hpp"
#include "../profiles/profiles.hpp"
#include "text_test_support.hpp"

void expect_decode_error(const std::string &text, const std::string &code);
void expect_rule_problem(const std::string &text, const std::string &code);
SamlDescriptor saml_of(const Descriptor &descriptor);
ReadDescriptor read_xml(const std::string &text, const std::vector<profiles::Profile> &profiles);
void expect_xml_error(const std::string &text, const std::string &code,
                      const std::vector<profiles::Profile> &profiles);
std::string written_xml(const SamlDescriptor &descriptor, const DescriptorIssuance &issuance);

struct ValidFixture {
    std::string_view name;
    const char *json;
    std::vector<profiles::Profile> profiles;
};
