#include "methods.hpp"
#include "descriptor_model.hpp"

#include "base64.hpp"
#include "checks.hpp"
#include "content.hpp"
#include "libraries.hpp"
#include "limits.hpp"
#include "metadata.hpp"
#include "mode.hpp"
#include "process.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
#include "sandbox.hpp"
#include "times.hpp"
#include "verify.hpp"
#include "version.hpp"

std::vector<std::string> method_names() {
    const ProcessState &state = process_state();
    return mode_method_names(state.mode,
                             state.settings.self_metadata_valid_for_seconds.has_value());
}

bool self_metadata_enabled() {
    return process_state().settings.self_metadata_valid_for_seconds.has_value();
}

CertificateInfo CertificateInfo::from_certificate(const Certificate &certificate) {
    CertificateInfo info = {
        .sha256 = certificate.sha256,
        .certificate = certificate.base64,
        .not_after = certificate.not_after,
        .has_key = certificate.has_key,
    };
    return info;
}

// Adds the rule IDs of one profile to the profile list if they are not there.
static void add_profile_rules(std::vector<ProfileRulesInfo> &rules, profiles::Profile profile) {
    std::string name(profiles::name(profile));
    for (const ProfileRulesInfo &entry : rules) {
        if (entry.name == name) {
            return;
        }
    }
    std::vector<std::string> rule_ids;
    for (ErrorRule rule : profiles::rule_ids(profile)) {
        rule_ids.push_back(std::string(error_rule_text(rule)));
    }
    rules.push_back({name, std::move(rule_ids)});
}

// The rules of `restrictions` as the words of the settings.
static RestrictionRulesInfo restriction_rules(const Restrictions &restrictions) {
    RestrictionRulesInfo info;
    if (restrictions.signature_algorithms.has_value()) {
        std::vector<std::string> words;
        for (SignatureMethod method : restrictions.signature_algorithms.value()) {
            words.emplace_back(signature_method_word(method));
        }
        info.signature_algorithms = words;
    }
    if (restrictions.digest_algorithms.has_value()) {
        std::vector<std::string> words;
        for (DigestMethod method : restrictions.digest_algorithms.value()) {
            words.emplace_back(digest_method_word(method));
        }
        info.digest_algorithms = words;
    }
    if (restrictions.encryption_algorithms.has_value()) {
        std::vector<std::string> words;
        for (EncryptionMethod method : restrictions.encryption_algorithms.value()) {
            words.emplace_back(encryption_method_word(method));
        }
        info.encryption_algorithms = words;
    }
    if (restrictions.key_transport_algorithms.has_value()) {
        std::vector<std::string> words;
        for (KeyEncryption value : restrictions.key_transport_algorithms.value()) {
            words.emplace_back(key_encryption_word(value));
        }
        info.key_transport_algorithms = words;
    }
    if (restrictions.signature_policy.has_value()) {
        info.signature_policy =
            std::string(signature_policy_text(restrictions.signature_policy.value()));
    }
    if (!restrictions.require.empty()) {
        std::vector<std::string> words;
        for (RequiredProperty property : restrictions.require) {
            words.emplace_back(required_property_word(property));
        }
        info.require = words;
    }
    return info;
}

ProcessInfo process_info() {
    const ProcessState &state = process_state();
    ProcessInfo info = {
        .name = "saml-glovebox",
        .version = saml_glovebox_version(),
        .interface = "1",
        .mode = std::string(mode_text(state.mode)),
    };
    info.sandbox_system_calls = system_calls_restricted();
    // The two file restrictions: of the start and of the requests.
    info.sandbox_files = files_restricted_at_start() && files_restricted();
    for (const Library &library : library_versions()) {
        LibraryInfo entry = {
            .name = library.name,
            .version = library.version,
        };
        info.libraries.push_back(entry);
    }

    info.fixed_limits = {
        {"request_bytes", MAX_REQUEST_BYTES},
        {"response_bytes", MAX_RESPONSE_BYTES},
    };
    switch (state.mode) {
    case Mode::SP:
    case Mode::IDP:
        info.fixed_limits.emplace_back("message_bytes", MAX_MESSAGE_BYTES);
        info.fixed_limits.emplace_back("metadata_bytes", MAX_METADATA_BYTES);
        break;
    case Mode::PEERS:
    case Mode::PUBLISH:
        info.fixed_limits.emplace_back("metadata_bytes", MAX_METADATA_BYTES);
        break;
    case Mode::FEED:
        info.fixed_limits.emplace_back("feed_bytes", MAX_FEED_BYTES);
        break;
    }
    const Limits &limits = state.settings.limits;
    const std::vector<std::pair<std::string, int64_t>> all_limits = {
        {"elements", limits.elements},
        {"attributes", limits.attributes},
        {"namespaces", limits.namespaces},
        {"namespace_uri_bytes", limits.namespace_uri_bytes},
        {"namespace_prefix_bytes", limits.namespace_prefix_bytes},
        {"inclusive_prefixes", limits.inclusive_prefixes},
        {"signatures", limits.signatures},
        {"nested_levels", limits.nested_levels},
        {"encrypted_in_child", limits.encrypted_in_child},
        {"certificates", limits.certificates},
    };
    for (const auto &[name, value] : all_limits) {
        if (mode_uses_setting(state.mode, "limits." + name)) {
            info.setting_limits.emplace_back(name, value);
        }
    }
    info.methods = method_names();
    if (state.mode == Mode::FEED) {
        for (const auto &[url, trust] : state.feed_sources) {
            std::vector<FeedCertificateInfo> certificates;
            for (const std::string &sha256 : trust.certificate_sha256) {
                for (const Certificate &certificate : trust.certificates) {
                    if (certificate.sha256 == sha256) {
                        certificates.push_back(
                            {.sha256 = sha256, .not_after = certificate.not_after});
                        break;
                    }
                }
            }
            info.feed_sources.push_back({
                .url = url,
                .mode = trust.signature ? "signature" : "configured",
                .certificate_sha256 = trust.certificate_sha256,
                .certificates = certificates,
                .require_valid_until = trust.require_valid_until,
            });
        }
        info.feed_input_dir = state.feed_input_dir;
        info.store_dir = state.store_dir;
        return info;
    }
    if (state.mode == Mode::PUBLISH) {
        info.publisher.push_back(CertificateInfo::from_certificate(publisher_certificate()));
        // The certificate file has no base64 text: the text is that of its DER bytes. The
        // process has the publisher key of the certificate: the start checked the pair.
        info.publisher.back().certificate = encode_base64(publisher_certificate().der);
        info.publisher.back().has_key = true;
        info.store_dir = state.store_dir;
        info.mdrpi_publisher = state.settings.mdrpi_publisher;
        info.assets_base_url = state.settings.assets_base_url;
        info.publish_max_validity_seconds = state.settings.publish_max_validity_seconds;
        return info;
    }

    info.entity_id = state.entity.entity_id;
    info.role = state.entity.role;
    if (state.mode != Mode::PEERS) {
        for (profiles::Profile profile : conforms_to_of(local_descriptor().form)) {
            info.conforms_to.emplace_back(profiles::name(profile));
        }
    }
    info.descriptor_sha256 = state.descriptor_sha256;
    for (const Certificate &certificate : state.entity.certificates) {
        if (certificate.for_signing) {
            info.signing.push_back(CertificateInfo::from_certificate(certificate));
        }
        if (certificate.for_encryption) {
            info.decryption.push_back(CertificateInfo::from_certificate(certificate));
        }
    }
    info.retired_keys = state.private_keys.retired_keys.size();
    info.endpoints = state.entity.endpoints;

    info.metadata_dir = state.metadata_dir.string();
    info.metadata_max_age_seconds = state.settings.metadata_max_age_seconds;
    info.metadata_trust = std::string(metadata_trust_text(state.settings.metadata_trust));
    info.metadata_trust_certificates = state.metadata_trust.size();
    info.metadata_algorithms = restriction_rules(state.settings.metadata_restrictions);
    if (state.settings.verification_signature_policy.has_value()) {
        info.verification_signature_policy = std::string(
            signature_policy_text(state.settings.verification_signature_policy.value()));
    } else {
        info.verification_signature_policy = "descriptor";
    }
    info.response_signing = std::string(response_signing_text(state.settings.response_signing));
    info.response_encryption =
        std::string(response_encryption_text(state.settings.response_encryption));
    info.response_encryption_algorithm =
        std::string(encryption_algorithm_text(state.settings.response_encryption_algorithm));
    info.decryption_signed_only = state.settings.decrypt_signed_only;
    info.allow_unsolicited = state.settings.allow_unsolicited;
    info.enforce_audience = state.settings.enforce_audience;
    info.enforce_destination_when_signed = state.settings.enforce_destination_when_signed;
    info.enforce_authn_statement = state.settings.enforce_authn_statement;
    info.clock_skew_seconds = state.settings.clock_skew_seconds;
    info.max_message_age_seconds = state.settings.max_message_age_seconds;
    info.replay.mode = "report";
    info.replay.contract = postgres_replay_contract();
    info.profile.default_name = std::string(profiles::name(state.settings.profile.default_profile));
    for (const auto &[entity_id, profile] : state.settings.profile.peers) {
        info.profile.peers.push_back({entity_id, std::string(profiles::name(profile))});
    }
    add_profile_rules(info.profile.rules, state.settings.profile.default_profile);
    for (const auto &[entity_id, profile] : state.settings.profile.peers) {
        (void)entity_id;
        add_profile_rules(info.profile.rules, profile);
    }
    info.restrictions.default_rules =
        restriction_rules(state.settings.restrictions.default_restrictions);
    for (const auto &[entity_id, entry] : state.settings.restrictions.peers) {
        info.restrictions.peers.push_back({entity_id, restriction_rules(entry)});
    }
    return info;
}

VerifiedResponse response_verify(const ResponseVerifyParams &params) {
    const ProcessState &state = process_state();

    // The signature policy: that of the descriptor, and the setting can make it stricter. The
    // restrictions of the issuer can add to it (verify.cpp).
    SignaturePolicy policy = SignaturePolicy::EITHER;
    if (state.settings.verification_signature_policy.has_value()) {
        policy = state.settings.verification_signature_policy.value();
    }
    if (state.entity.want_assertions_signed) {
        policy = joined_signature_policy(policy, SignaturePolicy::ASSERTIONS);
    }
    // The caller says which ACS received the response. It must be an ACS of the local
    // entity; the assertion's Recipient must name exactly it.
    std::string recipient = required_recipient(params.requirement);
    bool local_acs = false;
    for (const Endpoint &endpoint : state.entity.endpoints) {
        if (endpoint.kind == EndpointKind::ASSERTION_CONSUMER_SERVICE &&
            endpoint.location == recipient) {
            local_acs = true;
        }
    }
    if (!local_acs) {
        throw invalid_params(
            ErrorDetail::RECIPIENT,
            "the receiving assertion consumer service is not an endpoint of the local entity");
    }
    Expectation expectation = {
        .root_names = {xml::SAMLP.Response},
        .expected_issuer = required_issuer(params.requirement),
        .policy = policy,
    };

    int64_t now = now_seconds();
    VerificationPolicy verification = make_verification_policy(now);
    VerifiedMessage message =
        verify_post_message(params.message.encoded, expectation, verification);
    std::vector<CheckedAssertion> checked =
        check_response(message, params.requirement, make_check_policy(now));
    return response_content(message, checked, make_content_policy());
}

Expectation Expectation::for_authn_request(bool want_authn_requests_signed) {
    SignaturePolicy policy = SignaturePolicy::OPTIONAL;
    if (want_authn_requests_signed) {
        policy = SignaturePolicy::RESPONSE;
    }
    Expectation expectation = {
        .root_names = {xml::SAMLP.AuthnRequest},
        // A request needs a signature if the descriptor of the local entity wants signed
        // requests, or if the metadata of the requester says that it signs its requests.
        .policy = policy,
        .require_root_signature_if_peer_signs = true,
        .encrypted_elements = EncryptedElementPolicy::SIGNED_REQUEST,
    };
    return expectation;
}

// The redirect input of a message, or nullptr for a post input.
static const RedirectInput *redirect_input(const MessageInput &message) {
    return std::get_if<RedirectInput>(&message);
}

// The post input of a message, or nullptr for a redirect input.
static const PostInput *post_input(const MessageInput &message) {
    return std::get_if<PostInput>(&message);
}

// The verified message of `message`: from the query string of a redirect, or from the
// value of a form field. A redirect must have the message in the parameter `field`, which
// is SAMLRequest for a request and SAMLResponse for a response.
static VerifiedMessage verify_message(const MessageInput &message, const Expectation &expectation,
                                      const std::string &field, const VerificationPolicy &policy) {
    const RedirectInput *redirect = redirect_input(message);
    if (redirect != nullptr) {
        VerifiedMessage verified = verify_redirect_message(redirect->query, expectation, policy);
        if (!verified.redirect.has_value()) {
            throw internal_error(ErrorDetail::REDIRECT,
                                 "a message of a redirect has no query string");
        }
        if (verified.redirect.value().field != field) {
            throw unsupported_error(ErrorDetail::MESSAGE_TYPE,
                                    "the message is in the wrong parameter of the query string");
        }
        return verified;
    }
    return verify_post_message(post_input(message)->encoded, expectation, policy);
}

DecodedAuthnRequest authn_request_decode(const AuthnRequestDecodeParams &params) {
    const ProcessState &state = process_state();
    Expectation expectation =
        Expectation::for_authn_request(state.entity.want_authn_requests_signed);
    int64_t now = now_seconds();
    VerificationPolicy verification = make_verification_policy(now);
    VerifiedMessage message =
        verify_message(params.message, expectation, "SAMLRequest", verification);
    Endpoint endpoint = check_authn_request(message, make_check_policy(now));
    return authn_request_content(message, endpoint);
}

Expectation Expectation::for_logout(const xml::Name &root_name, const std::string &issuer) {
    Expectation expectation = {
        .root_names = {root_name},
        .expected_issuer = issuer,
        .policy = SignaturePolicy::RESPONSE,
    };
    return expectation;
}

VerifiedLogoutRequest logout_request_verify(const LogoutRequestVerifyParams &params) {
    // No issuer is expected: the request is from each peer that the metadata trusts, and
    // only the caller knows which peers have a part in the session.
    Expectation expectation = Expectation::for_logout(xml::SAMLP.LogoutRequest, "");
    int64_t now = now_seconds();
    VerificationPolicy verification = make_verification_policy(now);
    VerifiedMessage message =
        verify_message(params.message, expectation, "SAMLRequest", verification);
    check_logout(message, Unsolicited{}, make_check_policy(now));
    return logout_request_content(message, make_content_policy());
}

VerifiedLogoutResponse logout_response_verify(const LogoutResponseVerifyParams &params) {
    Expectation expectation = Expectation::for_logout(xml::SAMLP.LogoutResponse, params.issuer);
    int64_t now = now_seconds();
    VerificationPolicy verification = make_verification_policy(now);
    VerifiedMessage message =
        verify_message(params.message, expectation, "SAMLResponse", verification);
    check_logout(message, Solicited{.request_id = params.request_id, .issuer = params.issuer},
                 make_check_policy(now));
    return logout_response_content(message);
}
