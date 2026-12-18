#include "descriptor_file.hpp"

#include <filesystem>
#include <string_view>
#include <variant>
#include <vector>

#include "descriptor_rules.hpp"
#include "descriptor_xml.hpp"
#include "files.hpp"
#include "refusal.hpp"
#include "json/descriptor.hpp"

std::string descriptor_problems_text(const std::filesystem::path &path,
                                     const std::vector<DescriptorProblem> &problems) {
    std::string text;
    for (const DescriptorProblem &problem : problems) {
        if (!text.empty()) {
            text += "; ";
        }
        text += problem.code + ": ";
        if (problem.xml_path.has_value()) {
            text += "at " + problem.xml_path.value() + ": ";
        } else if (!problem.pointer.empty()) {
            text += "at " + problem.pointer + ": ";
        }
        text += problem.message;
    }
    return text + " (the descriptor " + path.string() + ")";
}

SamlDescriptor checked_descriptor(const std::filesystem::path &path, std::string_view text) {
    Descriptor decoded;
    try {
        decoded = json::decode_descriptor(text);
    } catch (const DescriptorError &error) {
        throw StartError{descriptor_problems_text(path, {error.problem})};
    }
    SamlDescriptor descriptor;
    switch (protocol_of(decoded)) {
    case SamlDescriptor::protocol:
        descriptor = std::get<SamlDescriptor>(decoded);
        break;
    }
    std::vector<DescriptorProblem> problems = descriptor_rule_problems(descriptor);
    for (const DescriptorProblem &problem : descriptor_profile_problems(descriptor)) {
        problems.push_back(problem);
    }
    if (!problems.empty()) {
        throw StartError{descriptor_problems_text(path, problems)};
    }
    return descriptor;
}

SamlDescriptor resolved_descriptor(const std::filesystem::path &path,
                                   const SamlDescriptor &descriptor) {
    SamlDescriptor resolved;
    try {
        resolved = resolve_descriptor(descriptor, directory_of(path));
    } catch (const DescriptorError &error) {
        throw StartError{descriptor_problems_text(path, {error.problem})};
    }
    std::vector<DescriptorProblem> problems = descriptor_certificate_problems(resolved);
    if (!problems.empty()) {
        throw StartError{descriptor_problems_text(path, problems)};
    }
    return resolved;
}
