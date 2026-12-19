// The verification of one incoming message: the XML rules, the issuer, the metadata of the
// issuer, each signature, and the signature policy. SPECIFICATION.md, section 6.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "decryption_keys.hpp"
#include "handles.hpp"
#include "metadata.hpp"
#include "profiles/profiles.hpp"
#include "redirect.hpp"
#include "restrictions.hpp"
#include "types.hpp"
#include "words.hpp"
#include "xml/xml.hpp"

// The top-level status code of a response. Throws a Refusal if the response has no status.
std::string status_code(xml::Node root);

// A message after verification. Each element that is still in the document has a verified
// signature of its own, or has no signature of its own.
struct VerifiedMessage {
    xml::Doc document;
    // The name of the root element, for example SAMLP.Response: one of the names of the
    // Expectation, so it stays valid when the document changes.
    xml::Name root_name;
    std::string issuer;
    // The profile of the issuer, selected from the settings by the issuer entity ID.
    profiles::Profile profile = profiles::WEB_SSO;
    // The restrictions of the settings for the issuer, selected as the profile.
    Restrictions restrictions;
    PeerMetadata metadata;
    std::vector<VerifiedSignature> signatures;
    std::vector<RemovedElement> removed;
    // True if the restrictions of the issuer removed an assertion with no signature that the
    // policy without them accepts.
    bool restrictions_removed_assertion = false;
    // True if the root has a verified signature.
    bool root_signed = false;
    // The number of encrypted elements that are still encrypted, and the number that the
    // process decrypted.
    int64_t not_decrypted = 0;
    int64_t decrypted = 0;
    // The encrypted elements that the process decrypted. Only the content of these is
    // decrypted content: an element in an encrypted element that is still encrypted is
    // never read.
    std::vector<xmlNode *> decrypted_elements;
    // The query string of the message, for a message of the HTTP-Redirect binding. Nothing
    // for a message of the HTTP-POST binding.
    std::optional<RedirectMessage> redirect;
};

// Whether an encrypted element needs a verified signature of the message.
enum class EncryptedElementPolicy : uint8_t {
    // The message rules and decryption.signed_only decide, as for each other method.
    AS_CONFIGURED,
    // An encrypted element is refused when the message has no verified signature of its
    // root or of the query string of the redirect binding. A request that is not signed
    // cannot make the process try its private keys.
    SIGNED_REQUEST,
};

// What the caller of verify_message expects.
struct Expectation {
    // The names that the root element can have, for example SAMLP.Response. Each is a
    // constant of xml/names.hpp.
    std::vector<xml::Name> root_names;
    // The issuer that the message must have, or "" for each issuer.
    std::string expected_issuer;
    // The effective signature policy of the message.
    SignaturePolicy policy = SignaturePolicy::EITHER;
    // For an AuthnRequest: the root must be signed if the metadata of the requester has
    // AuthnRequestsSigned. This changes the policy to RESPONSE after the metadata read.
    bool require_root_signature_if_peer_signs = false;
    // A rule for encrypted elements in addition to decryption.signed_only.
    EncryptedElementPolicy encrypted_elements = EncryptedElementPolicy::AS_CONFIGURED;

    // What authn_request.decode expects of a message, with the local entity flag that says
    // that the process signs its authentication requests. The caller checks the role of
    // the local entity. The body is in methods.cpp.
    static Expectation for_authn_request(bool want_authn_requests_signed);
    // What a logout method expects of a message: the root `root_name`, from `issuer` ("" for
    // each issuer). A logout message always needs a signature: of the XML, or of the query
    // string. The body is in methods.cpp.
    static Expectation for_logout(const xml::Name &root_name, const std::string &issuer);
};

// The policy and the data of one verification: the limits, the profiles and the
// restrictions of the peers, the setting for encrypted content, the local decryption keys and the
// metadata of the issuer.
struct VerificationPolicy {
    const Limits &limits;
    const profiles::Selection &profiles;
    const RestrictionSelection &restrictions;
    bool decrypt_signed_only = false;
    const DecryptionKeys &decryption;
    MetadataPolicy metadata;
};

// Verifies one message. `xml` is the XML of the message, after the decoding of its binding.
// `redirect` is the query string of the HTTP-Redirect binding, or nothing for a message of
// the HTTP-POST binding: a valid signature of the query string counts as a signature of the
// root. The result has `redirect`. Throws a Refusal if the message breaks a rule.
VerifiedMessage verify_message(const std::string &xml, const Expectation &expectation,
                               const std::optional<RedirectMessage> &redirect,
                               const VerificationPolicy &policy);

// Decodes the value of a form field of the HTTP-POST binding (base64 text) and verifies the
// message.
VerifiedMessage verify_post_message(const std::string &encoded, const Expectation &expectation,
                                    const VerificationPolicy &policy);

// Reads the raw query string of the HTTP-Redirect binding and verifies the message. The
// result has what the query string has, in `redirect`.
VerifiedMessage verify_redirect_message(const std::string &query, const Expectation &expectation,
                                        const VerificationPolicy &policy);

// The assertions of a message that are in no other assertion: the saml:Assertion children of
// the root, and the decrypted assertion of each saml:EncryptedAssertion child of the root,
// in document order.
std::vector<xml::Node> top_assertions(const VerifiedMessage &message);

// True if a verified signature covers the namespace declaration of `prefix` that is in
// scope at `element`, also when only an attribute value uses the prefix (as in xsi:type):
// the signature is on `element` or on an element around it, and the PrefixList of its
// exclusive canonicalization has the prefix ("#default" for "").
bool signature_covers_value_prefix(const VerifiedMessage &message, xml::Node element,
                                   const std::string &prefix);

// True if the element is a verified, signed element of the message: its ID is in
// message.signatures.
bool has_verified_signature(const VerifiedMessage &message, xml::Node element);
