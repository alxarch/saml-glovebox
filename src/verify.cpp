#include <algorithm>
#include <cstdint>
#include <utility>

#include "verify.hpp"

#include "algorithms.hpp"
#include "base64.hpp"
#include "decrypt.hpp"
#include "limits.hpp"
#include "refusal.hpp"
#include "signature.hpp"
#include "xml/xml.hpp"

static const char ENTITY_FORMAT[] = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";

std::string status_code(xml::Node root) {
    std::string_view value = root.expect_one_child(xml::SAMLP.Status, ErrorDetail::STATUS)
                                 .expect_one_child(xml::SAMLP.StatusCode, ErrorDetail::STATUS)
                                 .attr("Value")
                                 .transform(trim)
                                 .value_or("");
    if (value.empty()) {
        throw malformed_error(ErrorDetail::STATUS, "the status code has no Value");
    }
    return std::string(value);
}

// The state of the walk through one message.
struct Walk {
    VerifiedMessage &message;
    const Expectation &expectation;
    const VerificationPolicy &policy;
    SigningCertificates &certificates;
    xmlNode *root = nullptr;
    // The signature policy without the restrictions of the issuer. `expectation` has the
    // policy with them.
    SignaturePolicy base_policy = SignaturePolicy::EITHER;
    // The signatures that were examined.
    int64_t signatures = 0;
    // The signed elements around the element of the present step.
    int64_t signed_depth = 0;
    // True if the signature of the query string of the redirect binding verifies. It signs
    // the whole XML of the message, so every element in it is covered.
    bool query_signed = false;
    // The decrypted elements around the element of the present step.
    int64_t encrypted_depth = 0;
    // The encrypted elements in the present child of the root.
    int64_t encrypted_in_child = 0;
    // The counts of the message and of its decrypted data.
    xml::Counts counts = {};
    // The private key operations of the message.
    int64_t key_operations = 0;
};

// The text of the saml:Issuer child of an element, with no white space around it. Returns
// "" if the element has no issuer. Throws a Refusal for two issuers, an issuer that is too
// long, and an issuer whose Format is not the entity format.
static std::string issuer_of(xml::Node element) {
    if (element.count(xml::SAML.Issuer) > 1) {
        throw issuer_error(ErrorDetail::TWO_ISSUERS, "", "an element has two issuers");
    }
    std::optional<xml::Node> issuer_element = element.find_child(xml::SAML.Issuer);
    if (!issuer_element.has_value()) {
        return "";
    }
    std::string issuer = std::string(trim(issuer_element.value().expect_text()));
    if (issuer.empty() || issuer.size() > MAX_ENTITY_ID_BYTES) {
        throw issuer_error(ErrorDetail::NOT_AN_ENTITY_ID, "", "an issuer is not an entity ID");
    }
    std::optional<std::string_view> format = issuer_element.value().attr("Format").transform(trim);
    if (format.has_value() && format.value() != ENTITY_FORMAT) {
        throw issuer_error(ErrorDetail::FORMAT, issuer,
                           "the format of an issuer is not the entity format");
    }
    return issuer;
}

// Adds the record of an element to `removed`.
static void add_removed(Walk &walk, xml::Node element, SignatureReason reason) {
    RemovedElement record = {
        .name = xml::clark_name(element.name()),
        .id = element.attr("ID").transform(copy_text).value_or(""),
        .reason = reason,
    };
    walk.message.removed.push_back(record);
}

// Removes an element from the document and adds its record to `removed`.
static void remove_element(Walk &walk, xml::Node element, SignatureReason reason) {
    add_removed(walk, element, reason);
    xml::remove_node(element.raw);
}

// What a step of the walk did with its element.
enum class ElementFate : uint8_t { KEPT, REMOVED };

// Counts one more signature of the message. Throws a Refusal at the limits.
static void count_signature(Walk &walk) {
    // Each signature canonicalizes all that is in its element, for each certificate.
    if (walk.signed_depth >= walk.policy.limits.nested_levels) {
        throw limit_error(ErrorDetail::SIGNED_DEPTH, "too many signed elements in signed elements");
    }
    walk.signatures = walk.signatures + 1;
    if (walk.signatures > walk.policy.limits.signatures) {
        throw limit_error(ErrorDetail::TOO_MANY_SIGNATURES, "the message has too many signatures");
    }
}

// Throws the Refusal for an element whose signature is present and not valid.
[[noreturn]] static void refuse_invalid_signature(const InvalidSignature &invalid,
                                                  const std::string &name,
                                                  profiles::Profile profile) {
    const ErrorDetail detail = error_detail_from_signature_reason(invalid.reason);
    std::optional<ErrorRule> rule = profiles::algorithm_rule(profile);
    if (invalid.rule.has_value()) {
        rule = invalid.rule;
    }
    if (invalid.reason == SignatureReason::NOT_PERMITTED && rule.has_value()) {
        throw signature_error(detail, rule,
                              "the signature of the element " + name + " is not valid");
    }
    throw signature_error(detail, "the signature of the element " + name + " is not valid");
}

// Verifies the signature of a signed element and adds its record to the message. A signature
// that is not valid is never ignored: it refuses the message if the element is the root or
// a top assertion, and it removes a different element.
//
// `plain` is true for the decrypted data of an encrypted element that no verified signature
// covers. Its signature was counted with the encrypted element. If it is not valid, the
// function does nothing more and returns REMOVED: the caller makes the element "not
// decrypted".
static ElementFate verify_own_signature(Walk &walk, xml::Node element, xml::Node signature,
                                        bool top_assertion, bool plain) {
    bool is_root = element.raw == walk.root;
    std::string name = xml::clark_name(element.name());
    if (!plain) {
        count_signature(walk);
    }

    SignatureResult result;
    if (element.count(xml::DSIG.Signature) > 1) {
        // Which signature counts is not clear.
        result = InvalidSignature{.reason = SignatureReason::TWO_SIGNATURES};
    } else {
        result = verify_signature({
            .element = element,
            .signature = signature,
            .position = position_of(element, xml::Node(walk.root)),
            .certificates = walk.certificates,
            .limits = walk.policy.limits,
            .profile = walk.message.profile,
            .restrictions = walk.message.restrictions,
        });
    }

    const InvalidSignature *invalid = invalid_signature(result);
    if (invalid != nullptr) {
        if (plain) {
            return ElementFate::REMOVED;
        }
        if (is_root || top_assertion) {
            refuse_invalid_signature(*invalid, name, walk.message.profile);
        }
        remove_element(walk, element, invalid->reason);
        return ElementFate::REMOVED;
    }
    const ValidSignature &valid = *valid_signature(result);
    VerifiedSignature record = {
        .element = name,
        .id = element.attr("ID").transform(copy_text).value_or(""),
        .algorithm = valid.method,
        .digest = valid.digest,
        .certificate_sha256 = valid.certificate_sha256,
        .coverage = valid.coverage,
    };
    walk.message.signatures.push_back(record);
    if (is_root) {
        walk.message.root_signed = true;
    }
    return ElementFate::KEPT;
}

// True if the signature policy refuses a message with no signature of its root.
static bool root_signature_required(SignaturePolicy policy) {
    return policy == SignaturePolicy::RESPONSE || policy == SignaturePolicy::BOTH;
}

// True if the signature policy needs a signature of each top assertion. The root is the
// first element of the walk, so root_signed is set before each assertion.
static bool assertion_signature_required(SignaturePolicy policy, bool root_signed) {
    // The compiler stops if a policy has no `case` here.
    switch (policy) {
    case SignaturePolicy::ASSERTIONS:
    case SignaturePolicy::BOTH:
        return true;
    case SignaturePolicy::EITHER:
        return !root_signed;
    case SignaturePolicy::RESPONSE:
    case SignaturePolicy::OPTIONAL:
        return false;
    }
    return true;
}

// Counts one more encrypted element of the message. Throws a Refusal at the limits.
static void count_encrypted_element(Walk &walk) {
    walk.signatures = walk.signatures + 1;
    if (walk.signatures > walk.policy.limits.signatures) {
        throw limit_error(ErrorDetail::TOO_MANY_SIGNATURES,
                          "the message has too many signatures and encrypted elements");
    }
    if (walk.encrypted_depth >= walk.policy.limits.nested_levels) {
        throw limit_error(ErrorDetail::ENCRYPTED_DEPTH,
                          "too many encrypted elements in encrypted elements");
    }
    walk.encrypted_in_child = walk.encrypted_in_child + 1;
    if (walk.encrypted_in_child > walk.policy.limits.encrypted_in_child) {
        throw limit_error(ErrorDetail::TOO_MANY_ENCRYPTED,
                          "too many encrypted elements in one child of the root");
    }
}

// Decrypts an encrypted element in its place and adds it to the message. Returns false if
// it stays encrypted: none of its children is then read. `covered` tells if a verified
// signature covers the element.
static bool decrypt_in_place(Walk &walk, xml::Node element, bool covered) {
    // An unsigned AuthnRequest has no encrypted content that it can use. Refuse it
    // before a private key operation: fake encrypted data must not make an
    // unauthenticated caller spend the work of a decryption.
    if (walk.expectation.encrypted_elements == EncryptedElementPolicy::SIGNED_REQUEST &&
        !walk.message.root_signed) {
        throw signature_error(error_detail_from_signature_reason(SignatureReason::NOT_SIGNED),
                              "an encrypted element needs a signed request");
    }
    // Every recognized encrypted element counts toward the limits before its shape is
    // examined: a malformed wrapper must not make the process do unbounded work.
    count_encrypted_element(walk);
    if (!covered) {
        // The decrypted data must have a signature of its own: see undo_decryption. It
        // counts here, for each answer of the decryption, so that the limit does not
        // tell if the data was XML.
        count_signature(walk);
    }
    // An encrypted element has exactly one EncryptedData. Without it there is no
    // content that the process decrypted, so the element stays encrypted.
    if (element.count(xml::XENC.EncryptedData) != 1) {
        walk.message.not_decrypted = walk.message.not_decrypted + 1;
        return false;
    }

    // With the setting decryption.signed_only, only data that a verified signature
    // covers is decrypted: an attacker then cannot send changed encrypted data.
    bool permitted = covered || !walk.policy.decrypt_signed_only;
    // Only an assertion can have a signature of its own. A name ID or an attribute that
    // no signature covers stays encrypted, with no private key operation.
    if (!covered && element.name() != xml::SAML.EncryptedAssertion) {
        permitted = false;
    }
    if (!permitted ||
        !decrypt_element(element.raw, walk.counts, walk.key_operations, walk.policy.decryption,
                         {.limits = walk.policy.limits,
                          .profile = walk.message.profile,
                          .restrictions = walk.message.restrictions,
                          .unauthenticated = !covered})) {
        // No key decrypts it: it can be for a different recipient. It stays encrypted.
        walk.message.not_decrypted = walk.message.not_decrypted + 1;
        return false;
    }
    walk.message.decrypted = walk.message.decrypted + 1;
    walk.message.decrypted_elements.push_back(element.raw);
    return true;
}

// Makes an encrypted element that the process decrypted "not decrypted" again: its
// decrypted data `plain` leaves the document, and the counts are those of before the
// decryption.
//
// An attacker can change encrypted data that no verified signature covers. Changed data
// that is still XML has a signature that is not valid, or none. If that had a different
// answer than data that is not XML, the attacker could learn the plain text from many
// changed messages (SPECIFICATION.md, section 6.7). Thus such data is in the document
// only with a verified signature of its own, and each other case has the one answer.
static void undo_decryption(Walk &walk, xml::Node plain, const xml::Counts &counts_before) {
    xml::remove_node(plain.raw);
    walk.counts = counts_before;
    walk.message.decrypted_elements.pop_back();
    walk.message.decrypted = walk.message.decrypted - 1;
    walk.message.not_decrypted = walk.message.not_decrypted + 1;
}

// Verifies an element and the elements in it, in document order. `assertions_around` is the
// number of assertions that the element is in. The function calls itself for each level of
// elements: xml::parse stopped a document of more than MAX_ELEMENT_DEPTH levels.
//
// After the call, the element is still in the document only if it has a verified signature
// of its own, or no signature of its own.
//
// `plain` is true if the element is the decrypted data of an encrypted element that no
// verified signature covers. Returns false, only for such an element, if it has no
// verified signature of its own: the caller undoes the decryption.
static bool verify_tree(Walk &walk, xml::Node element, int64_t assertions_around, bool plain) {
    // The content of the XML Signature and XML Encryption elements is not SAML.
    if (element.name().namespace_uri == xml::NS_DSIG ||
        element.name().namespace_uri == xml::NS_XENC) {
        return true;
    }

    bool is_root = element.raw == walk.root;
    bool is_assertion = element.name() == xml::SAML.Assertion;
    // An assertion that is in no other assertion: the signature policy is for these.
    bool top_assertion = is_assertion && assertions_around == 0;

    if (element.parent().raw == walk.root) {
        walk.encrypted_in_child = 0;
    }

    std::optional<xml::Node> signature = element.find_child(xml::DSIG.Signature);
    bool is_signed = signature.has_value();
    if (plain && !is_signed) {
        return false;
    }
    if (is_signed && verify_own_signature(walk, element, signature.value(), top_assertion, plain) ==
                         ElementFate::REMOVED) {
        return !plain;
    }

    // The signature policy. The signature of a query string also sets root_signed.
    if (is_root && !is_signed && !walk.message.root_signed &&
        root_signature_required(walk.expectation.policy)) {
        std::optional<ErrorRule> rule;
        if (!root_signature_required(walk.base_policy)) {
            rule = walk.message.root_name == xml::SAMLP.AuthnRequest
                       ? ErrorRule::RESTRICTIONS_REQ_01
                       : ErrorRule::RESTRICTIONS_SIG_01;
        }
        throw signature_error(error_detail_from_signature_reason(SignatureReason::NOT_SIGNED), rule,
                              "the element " + xml::clark_name(element.name()) +
                                  " has no signature");
    }
    if (top_assertion && !is_signed &&
        assertion_signature_required(walk.expectation.policy, walk.message.root_signed)) {
        if (!assertion_signature_required(walk.base_policy, walk.message.root_signed)) {
            walk.message.restrictions_removed_assertion = true;
        }
        remove_element(walk, element, SignatureReason::NOT_SIGNED);
        return true;
    }

    // An encrypted element. The signature of an element around it was verified before
    // this point, because the signature is for the encrypted data.
    bool is_encrypted = is_encrypted_element(element.raw);
    bool covered = walk.query_signed || walk.signed_depth > 0 || is_signed;
    xml::Counts counts_before = walk.counts;
    if (is_encrypted && !decrypt_in_place(walk, element, covered)) {
        return true;
    }
    bool plain_children = is_encrypted && !covered;

    // The same rules apply to the content, also to decrypted content. A signature of an
    // encrypted element covers its decrypted content too.
    int64_t signed_levels = is_signed ? 1 : 0;
    int64_t encrypted_levels = is_encrypted ? 1 : 0;
    int64_t inner_assertions = is_assertion ? assertions_around + 1 : assertions_around;
    walk.signed_depth = walk.signed_depth + signed_levels;
    walk.encrypted_depth = walk.encrypted_depth + encrypted_levels;
    // verify_tree can remove the child: the loop finds the next child before the body runs.
    for (xml::Node child : element.children()) {
        if (!verify_tree(walk, child, inner_assertions, plain_children)) {
            // The decrypted data is the one child: decrypt_element examined that.
            undo_decryption(walk, child, counts_before);
        }
    }
    walk.encrypted_depth = walk.encrypted_depth - encrypted_levels;
    walk.signed_depth = walk.signed_depth - signed_levels;
    return true;
}

// True if the element or an element in it has a ds:Signature child.
static bool has_signature(xml::Node element) {
    for (xml::Node child : element.children()) {
        if (child.name() == xml::DSIG.Signature || has_signature(child)) {
            return true;
        }
    }
    return false;
}

// The name of the root: the one of `expectation` that it has. Throws a Refusal if it has
// none of them, or if the message is not SAML 2.0.
static xml::Name message_type(xml::Node root, const Expectation &expectation) {
    std::optional<xml::Name> type;
    for (const xml::Name &name : expectation.root_names) {
        if (root.name() == name) {
            type = name;
        }
    }
    if (!type.has_value()) {
        throw unsupported_error(ErrorDetail::MESSAGE_TYPE,
                                "the message is not of a type that the method accepts");
    }
    if (root.attr("Version").value_or("") != "2.0") {
        throw unsupported_error(ErrorDetail::VERSION, "the message is not SAML 2.0");
    }
    return type.value();
}

// The issuer of the message: that of the root, or that of its first assertion that is not
// encrypted. Throws a Refusal if there is none or if it is not the expected issuer.
static std::string message_issuer(xml::Node root, const Expectation &expectation) {
    std::string issuer = issuer_of(root);
    if (issuer.empty()) {
        issuer = issuer_of(root.find_child(xml::SAML.Assertion).value_or(xml::MISSING));
    }
    if (issuer.empty()) {
        throw issuer_error(ErrorDetail::NO_ISSUER, "", "the message has no issuer");
    }
    if (!expectation.expected_issuer.empty() && issuer != expectation.expected_issuer) {
        throw issuer_error(ErrorDetail::NOT_EXPECTED, issuer,
                           "the issuer of the message is not the expected issuer");
    }
    return issuer;
}

// The restriction `encrypted_assertions`: no child of the root is an assertion that is
// not encrypted. The function reads the message as it was sent, before the first private key
// operation: its answer is the same for each result of a decryption, so it does not tell if
// changed encrypted data was decrypted (SPECIFICATION.md, section 6.7).
static void check_assertions_are_encrypted(const VerifiedMessage &message, xml::Node root) {
    if (message.root_name == xml::SAMLP.Response &&
        restrictions_require(message.restrictions, RequiredProperty::ENCRYPTED_ASSERTIONS) &&
        root.count(xml::SAML.Assertion) > 0) {
        throw condition_error(ConditionCheck::RESTRICTIONS, ErrorRule::RESTRICTIONS_ENC_01,
                              "the settings need each assertion of the peer to be encrypted");
    }
}

// Verifies the signature of the query string of a redirect and adds its record to the
// message. Throws a Refusal if no certificate verifies it.
static void verify_query_signature(VerifiedMessage &message, const RedirectMessage &redirect,
                                   const SigningCertificates &certificates) {
    // SigAlg must be a permitted signature algorithm.
    std::optional<SignatureMethod> method = signature_method_from_uri(redirect.algorithm);
    bool valid = false;
    if (method.has_value() &&
        !profiles::permits_signature_method(message.profile, method.value())) {
        throw signature_error(ErrorDetail::NOT_PERMITTED, profiles::algorithm_rule(message.profile),
                              "the signature algorithm is not permitted");
    }
    if (method.has_value() &&
        !restrictions_permit_signature(message.restrictions, method.value())) {
        throw signature_error(ErrorDetail::NOT_PERMITTED, ErrorRule::RESTRICTIONS_ALG_01,
                              "the settings do not permit the signature algorithm");
    }
    if (method.has_value()) {
        const SignatureValue signature = {
            .method = method.value(),
            .value = redirect.signature,
            .signed_bytes = redirect.signed_text,
        };
        for (const SigningCertificate &entry : certificates.entries) {
            if (signature_value_valid(signature, entry.certificate)) {
                VerifiedSignature record = {
                    .element = "query",
                    .algorithm = method.value(),
                    .certificate_sha256 = entry.certificate.sha256,
                    .coverage = {.target = SignatureTarget::QUERY},
                };
                message.signatures.push_back(record);
                valid = true;
                break;
            }
        }
    }
    if (!valid) {
        throw signature_error(error_detail_from_signature_reason(SignatureReason::NOT_VERIFIED),
                              "the signature of the query string is not valid");
    }
}

VerifiedMessage verify_message(const std::string &xml, const Expectation &expectation,
                               const std::optional<RedirectMessage> &redirect,
                               const VerificationPolicy &verification) {
    // 1. The XML rules, and the IDs.
    VerifiedMessage message;
    message.redirect = redirect;
    xml::Counts counts;
    message.document = xml::parse_counted(xml, MAX_MESSAGE_BYTES, counts, verification.limits);
    xml::register_ids(message.document.get());
    xml::Node root = xml::root_of(message.document.get());

    // 2. The type of the message.
    message.root_name = message_type(root, expectation);

    // 3. The issuer: that of the root, or that of the first assertion that is not
    // encrypted. The certificates of the issuer are necessary before the walk, and the
    // walk does the decryption.
    message.issuer = message_issuer(root, expectation);

    // 4. The profile and the restrictions of the issuer select the stricter incoming rules.
    // They come from the settings by the issuer ID, never from the message.
    message.profile = profiles::for_peer(verification.profiles, message.issuer);
    message.restrictions = restrictions_for_peer(verification.restrictions, message.issuer);

    check_assertions_are_encrypted(message, root);

    // 5. The certificates of the issuer, from its metadata file.
    message.metadata = load_peer_metadata(message.issuer, verification.metadata);
    SigningCertificates certificates = prepare_certificates(message.metadata.role.certificates);
    bool query_signed = redirect.has_value() && redirect.value().is_signed;
    if (certificates.entries.empty() && (query_signed || has_signature(root))) {
        throw metadata_error({.cause = MetadataCause::NO_CERTIFICATE,
                              .entity = message.issuer,
                              .path = message.metadata.path},
                             "the metadata of the entity has no signing certificate");
    }

    // 6. The signature of the query string of a redirect. A valid one counts as a
    // signature of the root.
    if (query_signed) {
        verify_query_signature(message, redirect.value(), certificates);
        message.root_signed = true;
    }

    // 7. Each signature, and the signature policy.
    Expectation policy = expectation;
    if (policy.require_root_signature_if_peer_signs &&
        message.metadata.role.authn_requests_signed) {
        policy.policy = SignaturePolicy::RESPONSE;
    }
    const SignaturePolicy base_policy = policy.policy;
    policy.policy =
        restricted_signature_policy(message.restrictions, message.root_name, base_policy);
    Walk walk{message, policy, verification, certificates};
    walk.root = root.raw;
    walk.base_policy = base_policy;
    walk.counts = counts;
    walk.query_signed = query_signed;
    verify_tree(walk, root, 0, false);

    // 8. Each assertion of the message is of the issuer whose certificates verified it.
    for (xml::Node assertion : top_assertions(message)) {
        if (issuer_of(assertion) != message.issuer) {
            throw issuer_error(ErrorDetail::ASSERTION_ISSUER, message.issuer,
                               "an assertion has a different issuer than the message");
        }
    }
    return message;
}

VerifiedMessage verify_post_message(const std::string &encoded, const Expectation &expectation,
                                    const VerificationPolicy &policy) {
    // The size of the decoded message is examined again in xml::parse.
    if (encoded.size() > MAX_MESSAGE_BYTES * 2) {
        throw limit_error(ErrorDetail::MESSAGE_TOO_LARGE, "the message is too large");
    }
    std::optional<std::string> xml = decode_base64(encoded);
    if (!xml.has_value()) {
        throw malformed_error(ErrorDetail::BASE64, "the message is not base64 text");
    }
    if (xml.value().size() > MAX_MESSAGE_BYTES) {
        throw limit_error(ErrorDetail::MESSAGE_TOO_LARGE, "the message is too large");
    }
    return verify_message(xml.value(), expectation, std::nullopt, policy);
}

VerifiedMessage verify_redirect_message(const std::string &query, const Expectation &expectation,
                                        const VerificationPolicy &policy) {
    RedirectMessage redirect = read_redirect_query(query);
    return verify_message(redirect.xml, expectation, redirect, policy);
}

std::vector<xml::Node> top_assertions(const VerifiedMessage &message) {
    std::vector<xml::Node> assertions;
    for (xml::Node child : xml::root_of(message.document.get()).children()) {
        if (child.name() == xml::SAML.Assertion) {
            assertions.push_back(child);
            continue;
        }
        // The assertion of an encrypted assertion that the process decrypted. An assertion
        // in an encrypted assertion that is still encrypted was put there by the sender
        // beside the encrypted data: it is not read.
        bool was_decrypted = false;
        for (xmlNode *element : message.decrypted_elements) {
            if (element == child.raw) {
                was_decrypted = true;
            }
        }
        if (was_decrypted && child.name() == xml::SAML.EncryptedAssertion) {
            for (xml::Node inner : child.children(xml::SAML.Assertion)) {
                assertions.push_back(inner);
            }
        }
    }
    return assertions;
}

bool signature_covers_value_prefix(const VerifiedMessage &message, xml::Node element,
                                   const std::string &prefix) {
    xml::Node root = xml::root_of(message.document.get());
    for (xml::Node current = element; current.exists(); current = current.parent()) {
        std::string id = current.attr("ID").transform(copy_text).value_or("");
        for (const VerifiedSignature &signature : message.signatures) {
            switch (signature.coverage.target) {
            case SignatureTarget::QUERY:
                // The query signature is for the exact XML bytes, including every
                // namespace declaration in them.
                return true;
            case SignatureTarget::WHOLE_DOCUMENT:
                if (current == root &&
                    prefix_list_covers(signature.coverage.value_prefixes, prefix)) {
                    return true;
                }
                break;
            case SignatureTarget::ELEMENT:
                if (!id.empty() && signature.id == id &&
                    prefix_list_covers(signature.coverage.value_prefixes, prefix)) {
                    return true;
                }
                break;
            }
        }
    }
    return false;
}

bool has_verified_signature(const VerifiedMessage &message, xml::Node element) {
    std::string id = element.attr("ID").transform(copy_text).value_or("");
    xml::Node root = xml::root_of(message.document.get());
    for (const VerifiedSignature &signature : message.signatures) {
        switch (signature.coverage.target) {
        case SignatureTarget::QUERY:
        case SignatureTarget::WHOLE_DOCUMENT:
            if (element == root) {
                return true;
            }
            break;
        case SignatureTarget::ELEMENT:
            if (!id.empty() && signature.id == id) {
                return true;
            }
            break;
        }
    }
    return false;
}
