#include "descriptor_test_support.hpp"

#include "../build.hpp"
#include "../descriptor_rules.hpp"
#include "../json/descriptor.hpp"
#include "../limits.hpp"
#include "../xml/xml.hpp"

std::string decode_error_code(const std::string &text) {
    try {
        (void)json::decode_descriptor(text);
    } catch (const DescriptorError &error) {
        return error.problem.code;
    }
    return "";
}

std::vector<std::string> rule_problem_codes(const std::string &text) {
    SamlDescriptor descriptor = saml_of(json::decode_descriptor(text));
    std::vector<std::string> codes;
    for (const DescriptorProblem &problem : descriptor_rule_problems(descriptor)) {
        codes.push_back(problem.code);
    }
    for (const DescriptorProblem &problem : descriptor_profile_problems(descriptor)) {
        codes.push_back(problem.code);
    }
    return codes;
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

std::string xml_error_code(const std::string &text,
                           const std::vector<profiles::Profile> &profiles) {
    try {
        (void)read_xml(text, profiles);
    } catch (const DescriptorError &error) {
        return error.problem.code;
    }
    return "";
}

std::string written_xml(const SamlDescriptor &descriptor, const DescriptorIssuance &issuance) {
    return serialize(write_descriptor(descriptor, issuance, Limits{}).get());
}
