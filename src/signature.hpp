// One XML signature: the examination before xmlsec gets it, and its verification.
// SPECIFICATION.md, sections 6.4.1 and 6.4.2.
#pragma once

#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "algorithms.hpp"
#include "descriptor.hpp"
#include "handles.hpp"
#include "profiles.hpp"
#include "xml/xml.hpp"

// One certificate of the issuer with the xmlsec keys manager that has its public key.
struct SigningCertificate {
    Certificate certificate;
    KeysManager manager;
};

// The certificates of the issuer of a message, ready for xmlsec.
struct SigningCertificates {
    std::vector<SigningCertificate> entries;
};

// The keys manager of one certificate: it has the public key of the certificate. Throws a
// Refusal if xmlsec cannot read or use the certificate. The caller decides whether the
// certificate is for signing; an encryption certificate also needs a manager.
KeysManager key_manager_of(const Certificate &certificate);

// Makes the keys managers for the signing certificates of `certificates`. Throws a Refusal
// if xmlsec cannot read a certificate.
SigningCertificates prepare_certificates(const std::vector<Certificate> &certificates);

// A signature that the rules refuse, and the reason.
struct InvalidSignature {
    SignatureReason reason;
};

// A signature that the rules and xmlsec accept. Every field is present.
struct ValidSignature {
    SignatureMethod method;
    DigestMethod digest;
    std::string certificate_sha256;
    // The PrefixList of the exclusive canonicalization of the reference, with "#default"
    // for the default namespace.
    std::vector<std::string> value_prefixes;
};

// The signature is either invalid or valid; invalid is first, so a default-constructed
// value is not a fake valid signature.
using SignatureResult = std::variant<InvalidSignature, ValidSignature>;

// Verifies the signature `signature`, a ds:Signature child of `element`, with each
// certificate. `is_root` is true if `element` is the root of the message: only the root can
// have a reference with an empty URI.
//
// The function examines the signature before xmlsec gets it, because xmlsec does the work
// that a signature tells it to do before it gives a result. A signature that does not obey
// the rules is not given to xmlsec.
//
// The function first finds the certificate whose key made the signature value, and gives the
// signature to xmlsec one time, with that certificate.
SignatureResult verify_signature(xml::Node element, xml::Node signature, bool is_root,
                                 SigningCertificates &certificates,
                                 profiles::Profile profile = profiles::Profile::WEB_SSO);
