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
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::STATUS,
            .message = "the status code has no Value",
        };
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
        throw Refusal{
            .reason = ErrorReason::ISSUER,
            .detail = ErrorDetail::TWO_ISSUERS,
            .message = "an element has two issuers",
            .data = IssuerErrorData{.entity = ""},
        };
    }
    std::optional<xml::Node> issuer_element = element.find_child(xml::SAML.Issuer);
    if (!issuer_element.has_value()) {
        return "";
    }
    std::string issuer = std::string(trim(issuer_element.value().expect_text()));
    if (issuer.empty() || issuer.size() > MAX_ENTITY_ID_BYTES) {
        throw Refusal{
            .reason = ErrorReason::ISSUER,
            .detail = ErrorDetail::NOT_AN_ENTITY_ID,
            .message = "an issuer is not an entity ID",
            .data = IssuerErrorData{.entity = ""},
        };
    }
    std::optional<std::string_view> format = issuer_element.value().attr("Format").transform(trim);
    if (format.has_value() && format.value() != ENTITY_FORMAT) {
        throw Refusal{
            .reason = ErrorReason::ISSUER,
            .detail = ErrorDetail::FORMAT,
            .message = "the format of an issuer is not the entity format",
            .data = IssuerErrorData{.entity = issuer},
        };
    }
    return issuer;
}

// Adds the record of an element to `removed`.
static void add_removed(Walk &walk, xml::Node element, SignatureReason reason) {
    RemovedElement record = {
        .name = element.local_name(),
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

// Verifies an element and the elements in it, in document order. `assertions_around` is the
// number of assertions that the element is in. The function calls itself for each level of
// elements: xml::parse stopped a document of more than MAX_ELEMENT_DEPTH levels.
//
// After the call, the element is still in the document only if it has a verified signature
// of its own, or no signature of its own.
static void verify_tree(Walk &walk, xml::Node element, int64_t assertions_around) {
    // The content of the XML Signature and XML Encryption elements is not SAML.
    if (element.name().namespace_uri == xml::NS_DSIG ||
        element.name().namespace_uri == xml::NS_XENC) {
        return;
    }

    bool is_root = element.raw == walk.root;
    // An assertion that is in no other assertion: the signature policy is for these.
    bool top_assertion = element.name() == xml::SAML.Assertion && assertions_around == 0;
    std::string name = element.local_name();

    if (element.parent().raw == walk.root) {
        walk.encrypted_in_child = 0;
    }

    std::optional<xml::Node> signature = element.find_child(xml::DSIG.Signature);
    bool is_signed = signature.has_value();
    if (is_signed) {
        // Each signature canonicalizes all that is in its element, for each certificate.
        if (walk.signed_depth >= walk.policy.limits.nested_levels) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::SIGNED_DEPTH,
                .message = "too many signed elements in signed elements",
            };
        }
        walk.signatures = walk.signatures + 1;
        if (walk.signatures > walk.policy.limits.signatures) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::TOO_MANY_SIGNATURES,
                .message = "the message has too many signatures",
            };
        }

        SignatureResult result;
        if (element.count(xml::DSIG.Signature) > 1) {
            // Which signature counts is not clear.
            result = InvalidSignature{.reason = SignatureReason::TWO_SIGNATURES};
        } else {
            result = verify_signature({
                .element = element,
                .signature = signature.value(),
                .position = position_of(element, xml::Node(walk.root)),
                .certificates = walk.certificates,
                .limits = walk.policy.limits,
                .profile = walk.message.profile,
            });
        }

        const InvalidSignature *invalid = invalid_signature(result);
        if (invalid != nullptr) {
            // A signature that is present and not valid is never ignored.
            if (is_root || top_assertion) {
                const ErrorDetail detail = error_detail_from_signature_reason(invalid->reason);
                const std::optional<ErrorRule> rule =
                    profiles::algorithm_rule(walk.message.profile);
                if (invalid->reason == SignatureReason::NOT_PERMITTED && rule.has_value()) {
                    throw Refusal{
                        .reason = ErrorReason::SIGNATURE,
                        .detail = detail,
                        .message = "the signature of the element " + name + " is not valid",
                        .rule = rule,
                    };
                }
                throw Refusal{
                    .reason = ErrorReason::SIGNATURE,
                    .detail = detail,
                    .message = "the signature of the element " + name + " is not valid",
                };
            }
            remove_element(walk, element, invalid->reason);
            return;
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
    }

    // The signature policy. The root is the first element of the walk, so root_signed is
    // set before each assertion.
    bool root_required = walk.expectation.policy == SignaturePolicy::RESPONSE ||
                         walk.expectation.policy == SignaturePolicy::BOTH;
    if (is_root && !is_signed && !walk.message.root_signed && root_required) {
        throw Refusal{
            .reason = ErrorReason::SIGNATURE,
            .detail = error_detail_from_signature_reason(SignatureReason::NOT_SIGNED),
            .message = "the element " + name + " has no signature",
        };
    }
    if (top_assertion && !is_signed) {
        bool needs_signature = false;
        // The compiler stops if a policy has no `case` here.
        switch (walk.expectation.policy) {
        case SignaturePolicy::ASSERTIONS:
        case SignaturePolicy::BOTH:
            needs_signature = true;
            break;
        case SignaturePolicy::EITHER:
            needs_signature = !walk.message.root_signed;
            break;
        case SignaturePolicy::RESPONSE:
        case SignaturePolicy::OPTIONAL:
            break;
        }
        if (needs_signature) {
            remove_element(walk, element, SignatureReason::NOT_SIGNED);
            return;
        }
    }

    // An encrypted element. The signature of an element around it was verified before
    // this point, because the signature is for the encrypted data.
    if (is_encrypted_element(element.raw)) {
        // An unsigned AuthnRequest has no encrypted content that it can use. Refuse it
        // before a private key operation: fake encrypted data must not make an
        // unauthenticated caller spend the work of a decryption.
        if (walk.expectation.encrypted_elements == EncryptedElementPolicy::SIGNED_REQUEST &&
            !walk.message.root_signed) {
            throw Refusal{
                .reason = ErrorReason::SIGNATURE,
                .detail = error_detail_from_signature_reason(SignatureReason::NOT_SIGNED),
                .message = "an encrypted element needs a signed request",
            };
        }
        // Every recognized encrypted element counts toward the limits before its shape is
        // examined: a malformed wrapper must not make the process do unbounded work.
        walk.signatures = walk.signatures + 1;
        if (walk.signatures > walk.policy.limits.signatures) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::TOO_MANY_SIGNATURES,
                .message = "the message has too many signatures and encrypted elements",
            };
        }
        if (walk.encrypted_depth >= walk.policy.limits.nested_levels) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::ENCRYPTED_DEPTH,
                .message = "too many encrypted elements in encrypted elements",
            };
        }
        walk.encrypted_in_child = walk.encrypted_in_child + 1;
        if (walk.encrypted_in_child > walk.policy.limits.encrypted_in_child) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::TOO_MANY_ENCRYPTED,
                .message = "too many encrypted elements in one child of the root",
            };
        }
        // An encrypted element has exactly one EncryptedData. Without it there is no
        // content that the process decrypted, so the element stays encrypted and none of
        // its children is read.
        if (element.count(xml::XENC.EncryptedData) != 1) {
            walk.message.not_decrypted = walk.message.not_decrypted + 1;
            return;
        }

        // With the setting decryption.signed_only, only data that a verified signature
        // covers is decrypted: an attacker then cannot send changed encrypted data.
        bool covered = walk.query_signed || walk.signed_depth > 0 || is_signed;
        bool permitted = covered || !walk.policy.decrypt_signed_only;
        if (!permitted ||
            !decrypt_element(element.raw, walk.counts, walk.key_operations, walk.policy.decryption,
                             {.limits = walk.policy.limits, .profile = walk.message.profile})) {
            // No key decrypts it: it can be for a different recipient. It stays encrypted.
            walk.message.not_decrypted = walk.message.not_decrypted + 1;
            return;
        }
        walk.message.decrypted = walk.message.decrypted + 1;
        walk.message.decrypted_elements.push_back(element.raw);
        walk.encrypted_depth = walk.encrypted_depth + 1;
        // A signature of the encrypted element covers its decrypted content too.
        if (is_signed) {
            walk.signed_depth = walk.signed_depth + 1;
        }
        // The same rules apply to the decrypted content.
        for (xml::Node child : element.children()) {
            verify_tree(walk, child, assertions_around);
        }
        if (is_signed) {
            walk.signed_depth = walk.signed_depth - 1;
        }
        walk.encrypted_depth = walk.encrypted_depth - 1;
        return;
    }

    if (is_signed) {
        walk.signed_depth = walk.signed_depth + 1;
    }
    int64_t inner_assertions = assertions_around;
    if (element.name() == xml::SAML.Assertion) {
        inner_assertions = inner_assertions + 1;
    }
    // verify_tree can remove the child: the loop finds the next child before the body runs.
    for (xml::Node child : element.children()) {
        verify_tree(walk, child, inner_assertions);
    }
    if (is_signed) {
        walk.signed_depth = walk.signed_depth - 1;
    }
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
    message.root_name = root.local_name();
    if (root.name().namespace_uri != xml::NS_SAMLP ||
        !has_text(expectation.root_names, message.root_name)) {
        throw Refusal{
            .reason = ErrorReason::UNSUPPORTED,
            .detail = ErrorDetail::MESSAGE_TYPE,
            .message = "the message is not of a type that the method accepts",
        };
    }
    if (root.attr("Version").value_or("") != "2.0") {
        throw Refusal{
            .reason = ErrorReason::UNSUPPORTED,
            .detail = ErrorDetail::VERSION,
            .message = "the message is not SAML 2.0",
        };
    }

    // 3. The issuer: that of the root, or that of the first assertion that is not
    // encrypted. The certificates of the issuer are necessary before the walk, and the
    // walk does the decryption.
    message.issuer = issuer_of(root);
    if (message.issuer.empty()) {
        message.issuer = issuer_of(root.find_child(xml::SAML.Assertion).value_or(xml::MISSING));
    }
    if (message.issuer.empty()) {
        throw Refusal{
            .reason = ErrorReason::ISSUER,
            .detail = ErrorDetail::NO_ISSUER,
            .message = "the message has no issuer",
            .data = IssuerErrorData{.entity = ""},
        };
    }
    if (!expectation.expected_issuer.empty() && message.issuer != expectation.expected_issuer) {
        throw Refusal{
            .reason = ErrorReason::ISSUER,
            .detail = ErrorDetail::NOT_EXPECTED,
            .message = "the issuer of the message is not the expected issuer",
            .data = IssuerErrorData{.entity = message.issuer},
        };
    }

    // 4. The profile of the issuer selects the stricter incoming rules. It comes from the
    // settings by the issuer ID, never from the message.
    message.profile = profiles::for_peer(verification.profiles, message.issuer);

    // 5. The certificates of the issuer, from its metadata file.
    message.metadata = load_peer_metadata(message.issuer, verification.metadata);
    SigningCertificates certificates = prepare_certificates(message.metadata.role.certificates);
    bool query_signed = redirect.has_value() && redirect.value().is_signed;
    if (certificates.entries.empty() && (query_signed || has_signature(root))) {
        throw Refusal{
            .reason = ErrorReason::METADATA,
            .detail = MetadataCause::NO_CERTIFICATE,
            .message = "the metadata of the entity has no signing certificate",
            .data = MetadataErrorData{.cause = MetadataCause::NO_CERTIFICATE,
                                      .entity = message.issuer,
                                      .path = message.metadata.path},
        };
    }

    // 6. The signature of the query string of a redirect. A valid one counts as a
    // signature of the root.
    if (query_signed) {
        // SigAlg must be a permitted signature algorithm.
        std::optional<SignatureMethod> method =
            signature_method_from_uri(redirect.value().algorithm);
        bool valid = false;
        if (method.has_value() &&
            !profiles::permits_signature_method(message.profile, method.value())) {
            const std::optional<ErrorRule> rule = profiles::algorithm_rule(message.profile);
            if (rule.has_value()) {
                throw Refusal{
                    .reason = ErrorReason::SIGNATURE,
                    .detail = ErrorDetail::NOT_PERMITTED,
                    .message = "the signature algorithm is not permitted",
                    .rule = rule,
                };
            }
            throw Refusal{
                .reason = ErrorReason::SIGNATURE,
                .detail = ErrorDetail::NOT_PERMITTED,
                .message = "the signature algorithm is not permitted",
            };
        }
        if (method.has_value()) {
            const SignatureValue signature = {
                .method = method.value(),
                .value = redirect.value().signature,
                .signed_bytes = redirect.value().signed_text,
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
            throw Refusal{
                .reason = ErrorReason::SIGNATURE,
                .detail = error_detail_from_signature_reason(SignatureReason::NOT_VERIFIED),
                .message = "the signature of the query string is not valid",
            };
        }
        message.root_signed = true;
    }

    // 6. Each signature, and the signature policy.
    Expectation policy = expectation;
    if (policy.require_root_signature_if_peer_signs &&
        message.metadata.role.authn_requests_signed) {
        policy.policy = SignaturePolicy::RESPONSE;
    }
    Walk walk{message, policy, verification, certificates};
    walk.root = root.raw;
    walk.counts = counts;
    walk.query_signed = query_signed;
    verify_tree(walk, root, 0);

    // 7. Each assertion of the message is of the issuer whose certificates verified it.
    for (xml::Node assertion : top_assertions(message)) {
        if (issuer_of(assertion) != message.issuer) {
            throw Refusal{
                .reason = ErrorReason::ISSUER,
                .detail = ErrorDetail::ASSERTION_ISSUER,
                .message = "an assertion has a different issuer than the message",
                .data = IssuerErrorData{.entity = message.issuer},
            };
        }
    }
    return message;
}

VerifiedMessage verify_post_message(const std::string &encoded, const Expectation &expectation,
                                    const VerificationPolicy &policy) {
    // The size of the decoded message is examined again in xml::parse.
    if (encoded.size() > MAX_MESSAGE_BYTES * 2) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::MESSAGE_TOO_LARGE,
            .message = "the message is too large",
        };
    }
    std::optional<std::string> xml = decode_base64(encoded);
    if (!xml.has_value()) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::BASE64,
            .message = "the message is not base64 text",
        };
    }
    if (xml.value().size() > MAX_MESSAGE_BYTES) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::MESSAGE_TOO_LARGE,
            .message = "the message is too large",
        };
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
