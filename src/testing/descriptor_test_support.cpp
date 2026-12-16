#include "descriptor_test_support.hpp"

#include "../build.hpp"
#include "../descriptor_rules.hpp"
#include "../json/descriptor.hpp"
#include "../limits.hpp"
#include "../xml/xml.hpp"
#include <doctest/doctest.h>

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
void expect_decode_error(const std::string &text, const std::string &code) {
    bool refused = false;
    try {
        (void)json::decode_descriptor(text);
    } catch (const DescriptorError &error) {
        refused = true;
        CHECK_EQ(error.problem.code, code);
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
void expect_rule_problem(const std::string &text, const std::string &code) {
    SamlDescriptor descriptor = saml_of(json::decode_descriptor(text));
    std::vector<DescriptorProblem> problems = descriptor_rule_problems(descriptor);
    const std::vector<DescriptorProblem> profile_problems = descriptor_profile_problems(descriptor);
    problems.insert(problems.end(), profile_problems.begin(), profile_problems.end());
    bool found = false;
    for (const DescriptorProblem &problem : problems) {
        if (problem.code == code) {
            found = true;
        }
    }
    CHECK(found);
}

SamlDescriptor saml_of(const Descriptor &descriptor) {
    switch (protocol_of(descriptor)) {
    case SamlDescriptor::protocol:
        return std::get<SamlDescriptor>(descriptor);
    }
}

ReadDescriptor read_xml(const std::string &text, const std::vector<profiles::Profile> &profiles) {
    xml::Doc document = xml::parse_own(text, MAX_METADATA_BYTES);
    return read_descriptor(xml::root_of(document.get()), profiles);
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
void expect_xml_error(const std::string &text, const std::string &code,
                      const std::vector<profiles::Profile> &profiles) {
    bool refused = false;
    try {
        (void)read_xml(text, profiles);
    } catch (const DescriptorError &error) {
        refused = true;
        CHECK_EQ(error.problem.code, code);
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
}

std::string written_xml(const SamlDescriptor &descriptor, const DescriptorIssuance &issuance) {
    return serialize(write_descriptor(descriptor, issuance, Limits{}).get());
}
