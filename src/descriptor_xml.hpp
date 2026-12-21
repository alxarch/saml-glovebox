// The descriptor and its XML. SPECIFICATION.md, section 13.1.5.
//
// - write_descriptor gives the md:EntityDescriptor of a descriptor. The output is fixed:
//   fixed prefixes, a fixed attribute order, the element order of the XML schemas, no white
//   space between elements, no comment. `conforms_to` is not in the XML.
// - read_descriptor gives the descriptor of an md:EntityDescriptor, or refuses it with one
//   code. It drops nothing: a node that it does not use refuses the document.
// - resolve_descriptor gives the descriptor with each `file` certificate as an `inline`
//   certificate.
//
// read_descriptor(write_descriptor(d), d.conforms_to) is resolve_descriptor(d): the start
// checks this on the descriptor of the process (descriptor-SELF-01).
#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "descriptor_model.hpp"
#include "xml/doc.hpp"
#include "xml/forward.hpp"

struct Limits;

// The data of an XML document that is not in the descriptor: the process makes it when it
// makes the XML (issuance data).
struct DescriptorIssuance {
    // validUntil of the root, UTC text such as "2026-12-06T10:00:00Z". Nothing: no
    // validUntil.
    std::optional<std::string> valid_until;
    // cacheDuration and ID of the root. Only read_descriptor gives them: write_descriptor
    // never writes them.
    std::optional<std::string> cache_duration;
    std::optional<std::string> id;
    // True if the root has a ds:Signature. Only read_descriptor gives it.
    bool signed_root = false;
};

// The folder of the certificate files of a descriptor.
struct CertificateFolder {
    std::filesystem::path path;
    // The name of the folder in an error: "the directory of the descriptor".
    std::string name;
};

// The descriptor with each certificate of a file as an inline certificate. A relative path
// is relative to `folder`, and each file must be beneath it. Throws DescriptorError
// descriptor-CERT-01 if a source does not give exactly one X.509 certificate that OpenSSL
// reads: a regular file, PEM or DER.
SamlDescriptor resolve_descriptor(const SamlDescriptor &descriptor,
                                  const CertificateFolder &folder);

// The md:EntityDescriptor of a resolved descriptor, with the validUntil of `issuance`. The
// caller adds a signature. Throws an internal error for a certificate of a file: the
// caller resolves the descriptor first.
xml::Doc write_descriptor(const SamlDescriptor &descriptor, const DescriptorIssuance &issuance,
                          const Limits &limits);

// The descriptor and the issuance data of an XML document.
struct ReadDescriptor {
    SamlDescriptor descriptor;
    DescriptorIssuance issuance;
};

// The descriptor of the md:EntityDescriptor `root`, with `conforms_to` as its list of
// profiles (the XML does not have it) and `protocol` saml. Each certificate is inline.
// Throws DescriptorError with a code of descriptor-XML-01 to -16 (SPECIFICATION.md, section
// 13.1.5) if the document has a node that the descriptor cannot hold, or if its descriptor
// breaks the schema or a rule with a code (descriptor-XML-16).
ReadDescriptor read_descriptor(xml::Node root, const std::vector<profiles::Profile> &conforms_to);

// descriptor-SELF-01: the strict reader gives `resolved` again from `xml`, the text of
// write_descriptor(resolved, ...), and the issuance data `issuance`: validUntil, and a
// signature of the root if `issuance.signed_root` is true. Nothing if it does; else a text
// that tells the difference. A difference is a defect of the executable: the start stops
// with status 133, and a method gives an internal error.
std::optional<std::string> descriptor_self_problem(const std::string &xml,
                                                   const SamlDescriptor &resolved,
                                                   const DescriptorIssuance &issuance);
