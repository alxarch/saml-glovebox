// One XML signature: the examination before xmlsec gets it, and its verification.
// SPECIFICATION.md, sections 6.4.1 and 6.4.2.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "algorithms.hpp"
#include "descriptor.hpp"
#include "handles.hpp"
#include "limits.hpp"
#include "profiles/profiles.hpp"
#include "restrictions.hpp"
#include "types.hpp"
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

// A signature value, and what it is for.
struct SignatureValue {
    SignatureMethod method;
    // The bytes of the value. For ECDSA they are the two numbers r and s, as XML Signature
    // has them.
    std::string value;
    // The bytes that were signed.
    std::string signed_bytes;
};

// True if the signature value is valid for the public key of the certificate. False for a key
// that is smaller than MIN_RSA_BITS or MIN_EC_BITS.
bool signature_value_valid(const SignatureValue &signature, const Certificate &certificate);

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
    // The rule of the settings that refused the algorithm (section 10.5). Nothing for each
    // other cause.
    std::optional<ErrorRule> rule;
};

// A signature that the rules and xmlsec accept. Every field is present.
struct ValidSignature {
    SignatureMethod method;
    DigestMethod digest;
    std::string certificate_sha256;
    // The target of the reference, its effective canonicalization transform and its
    // PrefixList.
    SignatureCoverage coverage;
};

// The signature is either invalid or valid; invalid is first, so a default-constructed
// value is not a fake valid signature.
using SignatureResult = std::variant<InvalidSignature, ValidSignature>;

// The invalid signature in `result`, or nullptr if `result` is valid.
const InvalidSignature *invalid_signature(const SignatureResult &result);

// The valid signature in `result`, or nullptr if `result` is invalid.
const ValidSignature *valid_signature(const SignatureResult &result);

// True if `result` is a valid signature.
bool is_valid_signature(const SignatureResult &result);

// The position of the signed element in the message.
enum class ElementPosition : uint8_t {
    ROOT,
    CHILD,
};

// The position of `element`: ROOT if `element` is the root of the message.
ElementPosition position_of(xml::Node element, xml::Node root);

// One signature to verify with its element, position, certificates, profile and
// restrictions.
struct SignatureCheck {
    xml::Node element;
    xml::Node signature;
    ElementPosition position;
    SigningCertificates &certificates;
    const Limits &limits;
    profiles::Profile profile = profiles::WEB_SSO;
    Restrictions restrictions = {};
};

// Verifies the signature `signature`, a ds:Signature child of `element`, with each
// certificate. `position` is ROOT if `element` is the root of the message: only the root
// can have a reference with an empty URI.
//
// The function examines the signature before xmlsec gets it, because xmlsec does the work
// that a signature tells it to do before it gives a result. A signature that does not obey
// the rules is not given to xmlsec.
//
// The function first finds the certificate whose key made the signature value, and gives the
// signature to xmlsec one time, with that certificate.
SignatureResult verify_signature(const SignatureCheck &check);
