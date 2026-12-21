// The descriptor file of the local entity: the checks that the start (process.cpp) and
// `saml-glovebox sp|idp sign-metadata` (metadata_command.cpp) both do. SPECIFICATION.md,
// section 13.1.
#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "descriptor_model.hpp"

// The text of the problems of a descriptor in a StartError: the code of each problem, the
// JSON pointer of its place, its message, and the path of the descriptor file. The text
// starts with the code of the first problem.
std::string descriptor_problems_text(const std::filesystem::path &path,
                                     const std::vector<DescriptorProblem> &problems);

// The SAML descriptor of `text`, the JSON of the descriptor file `path`:
// json::decode_descriptor, the rules with a code (descriptor_rule_problems) and the rules of
// each profile of conforms_to (descriptor_profile_problems). Throws StartError with the code
// of each problem.
SamlDescriptor checked_descriptor(const std::filesystem::path &path, std::string_view text);

// `descriptor` with each certificate inline (resolve_descriptor, descriptor-CERT-01): a
// certificate file is beneath `certificates_dir`, the folder of --certificates-dir, or
// beneath the directory of `path` if it is "". Then descriptor-CERT-02 on the DER bytes.
// Throws StartError with the code of each problem, and for a folder of --certificates-dir
// that cannot be opened.
SamlDescriptor resolved_descriptor(const std::filesystem::path &path,
                                   const SamlDescriptor &descriptor,
                                   const std::string &certificates_dir);
