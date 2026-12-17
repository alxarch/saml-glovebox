// The check of the signed metadata of the local entity, for metadata.sign
// (create_metadata.cpp) and for `saml-glovebox sp|idp sign-metadata` (metadata_command.cpp). It
// uses the structs of descriptor_model.hpp, so it is not in create.hpp.
#pragma once

#include <string>

#include "descriptor.hpp"
#include "descriptor_model.hpp"
#include "descriptor_xml.hpp"
#include "limits.hpp"

// `xml` is the write of `resolved` with the issuance data `issuance` and a signature of the
// root. Throws an internal error with descriptor-SELF-01 if the strict reader does not give
// `resolved` and `issuance` again, and an internal error if the signature does not verify
// with `certificate`.
void check_own_metadata(const std::string &xml, const SamlDescriptor &resolved,
                        const DescriptorIssuance &issuance, const Certificate &certificate,
                        const Limits &limits);
