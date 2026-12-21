#include "descriptor_file.hpp"

#include <filesystem>
#include <string_view>
#include <variant>
#include <vector>

#include "descriptor_rules.hpp"
#include "descriptor_xml.hpp"
#include "files.hpp"
#include "folder.hpp"
#include "handles.hpp"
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
                                   const SamlDescriptor &descriptor,
                                   const std::string &certificates_dir) {
    CertificateFolder folder = {
        .path = directory_of(path),
        .name = "the directory of the descriptor",
    };
    if (!certificates_dir.empty()) {
        folder = {.path = certificates_dir, .name = "the folder of --certificates-dir"};
        // The folder must exist, also for a descriptor with no certificate file.
        FileDescriptor opened = open_start_folder(certificates_dir, folder.name);
    }
    SamlDescriptor resolved;
    try {
        resolved = resolve_descriptor(descriptor, folder);
    } catch (const DescriptorError &error) {
        throw StartError{descriptor_problems_text(path, {error.problem})};
    }
    std::vector<DescriptorProblem> problems = descriptor_certificate_problems(resolved);
    if (!problems.empty()) {
        throw StartError{descriptor_problems_text(path, problems)};
    }
    return resolved;
}
