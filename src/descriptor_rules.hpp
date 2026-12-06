// The rules of the descriptor that its schema cannot state, and the rules of the profiles
// of `conforms_to`. SPECIFICATION.md, sections 13.1.1 and 13.1.3. Each function takes the
// structs of descriptor_model.hpp and gives the problems that it finds, in a fixed order,
// with the code of each rule. An empty list is a descriptor with no problem.
#pragma once

#include <vector>

#include "descriptor_model.hpp"

// The rules with a code that need no key and no certificate:
//   descriptor-INDEX-01     in an indexed list, each index is there one time;
//   descriptor-INDEX-02     default_index is an index of its list;
//   descriptor-ENDPOINT-01  in an endpoint list, a binding with a location is there one time;
//   descriptor-LANG-01      in a list of ui_info, a language is there one time;
//   descriptor-ATTR-01      in entity_attributes, a name with its name format is there one time;
//   descriptor-ALG-02       max_key_bits is not less than min_key_bits;
//   descriptor-EXT-01       an extensions list has 256 elements at most in all its levels;
//   descriptor-CERT-02      a certificate source is not in two keys that have a use in common.
// json::decode_descriptor checks descriptor-JSON-01, -ID-01, -TEXT-01 and -TEXT-02. The start
// checks descriptor-CERT-02 again on the DER bytes of the certificates.
std::vector<DescriptorProblem> descriptor_rule_problems(const SamlDescriptor &descriptor);

// descriptor-CERT-02 on the DER bytes of the certificates of a resolved descriptor
// (resolve_descriptor): a certificate is not in two keys that have a use in common. Two
// sources with different text can give the same certificate: a file and an inline copy.
std::vector<DescriptorProblem> descriptor_certificate_problems(const SamlDescriptor &resolved);

// descriptor-ALG-01: if algorithm_support has signing_methods, one of them is `method`, the
// algorithm of the signatures of the process and of the metadata, and `key_bits`, the size
// of the signing key, is in its min_key_bits to max_key_bits. The metadata must advertise
// the method that signs it.
std::vector<DescriptorProblem> descriptor_signing_method_problems(const SamlDescriptor &descriptor,
                                                                  SignatureMethod method,
                                                                  int64_t key_bits);

// The rules of each profile of `conforms_to` that need no key and no certificate: the
// rules that descriptor.schema.json applies in saml2int_rules and eidas_rules. The code of
// a problem is the ID of the profile rule (saml2int-SDP-G04, eidas-MD-04) or
// descriptor-EIDAS-01.
std::vector<DescriptorProblem> descriptor_profile_problems(const SamlDescriptor &descriptor);
