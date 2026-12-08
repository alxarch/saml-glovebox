// The results of process.info, metadata.self and the create methods (encode.hpp).
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "encode.hpp"
#include "results_reflect.hpp"

namespace json {

// ---- The create methods ----

// The shape `EncodedMessage`.
struct EncodedMessageOut {
    std::string id;
    std::string issue_instant;
    std::string binding;
    std::string destination;
    std::string form_field;
    std::optional<std::string> encoded;
    std::optional<std::string> query;
    std::optional<std::vector<std::string>> assertion_ids;
    std::optional<bool> encrypted;
};

std::string encode_encoded_message(const std::string &id, const EncodedMessage &message) {
    const EncodedMessageOut result = {
        .id = message.id,
        .issue_instant = message.issue_instant,
        .binding = std::string(binding_text(message.binding)),
        .destination = message.destination,
        .form_field = message.form_field,
        .encoded = message.encoded,
        .query = message.query,
        .assertion_ids = message.assertion_ids,
        .encrypted = message.encrypted,
    };
    return write_result_response(id, result);
}

// ---- metadata.self ----

struct SelfMetadataOut {
    std::string xml;
    std::string valid_until;
    std::string sha256;
};

std::string encode_self_metadata(const std::string &id, const SelfMetadata &metadata) {
    const SelfMetadataOut result = {
        .xml = metadata.xml,
        .valid_until = metadata.valid_until,
        .sha256 = metadata.sha256,
    };
    return write_result_response(id, result);
}

// ---- process.info ----

struct LimitsOut {
    int64_t request_ms = 0;
    size_t request_bytes = 0;
    size_t response_bytes = 0;
    size_t message_bytes = 0;
    int64_t elements = 0;
    int64_t attributes = 0;
    int64_t namespaces = 0;
    int64_t namespace_uri_bytes = 0;
    int64_t namespace_prefix_bytes = 0;
    int64_t inclusive_prefixes = 0;
    int64_t signatures = 0;
    int64_t nested_levels = 0;
    int64_t encrypted_in_child = 0;
    int64_t certificates = 0;
};

struct CertificateOut {
    std::string sha256;
    std::string certificate;
    std::string not_after;
    bool has_key = false;
};

struct EntityOut {
    std::string entity_id;
    std::string role;
    std::string descriptor_sha256;
    std::vector<CertificateOut> signing;
    std::vector<CertificateOut> decryption;
    size_t retired_keys = 0;
    std::vector<EndpointOut> endpoints;
};

struct VerificationPolicyOut {
    std::string signature;
};

struct ResponsePolicyOut {
    std::string signing;
    std::string encryption;
    std::string encryption_algorithm;
};

struct DecryptionPolicyOut {
    bool signed_only = false;
};

struct ChecksPolicyOut {
    bool allow_unsolicited = false;
    bool enforce_audience = true;
    bool enforce_destination_when_signed = true;
    bool enforce_authn_statement = true;
    int64_t clock_skew_seconds = 0;
    int64_t max_message_age_seconds = 0;
};

struct PolicyOut {
    VerificationPolicyOut verification;
    ResponsePolicyOut response;
    DecryptionPolicyOut decryption;
    ChecksPolicyOut checks;
};

// The startup interlock of the gate: the mode, then the fields of the contract.
struct ReplayReportOut {
    std::string mode;
    rfl::Flatten<ReplayContractOut> contract;
};

struct ProfileOut {
    // `default` is a keyword of C++.
    rfl::Rename<"default", std::string> default_name;
    // One member for each peer: its entity ID, with the name of its profile as the value.
    rfl::Object<std::string> peers;
    // One member for each profile: its name, with the IDs of its rules as the value.
    rfl::Object<std::vector<std::string>> rules;
};

struct ProcessInfoOut {
    std::string name;
    std::string version;
    std::string interface;
    // One member for each library: its name, with its version as the value.
    rfl::Object<std::string> libraries;
    LimitsOut limits;
    EntityOut entity;
    std::string metadata_dir;
    int64_t metadata_max_age_seconds = 0;
    std::string metadata_trust;
    size_t metadata_trust_certificates = 0;
    PolicyOut policy;
    ReplayReportOut replay;
    ProfileOut profile;
    std::vector<std::string> methods;
};

static CertificateOut to_result(const CertificateInfo &certificate) {
    return CertificateOut{
        .sha256 = certificate.sha256,
        .certificate = certificate.certificate,
        .not_after = certificate.not_after,
        .has_key = certificate.has_key,
    };
}

std::string encode_process_info(const std::string &id, const ProcessInfo &info) {
    ProcessInfoOut result = {
        .name = info.name,
        .version = info.version,
        .interface = info.interface,
        .limits =
            {
                .request_ms = info.limit_request_ms,
                .request_bytes = info.limit_request_bytes,
                .response_bytes = info.limit_response_bytes,
                .message_bytes = info.limit_message_bytes,
                .elements = info.limit_elements,
                .attributes = info.limit_attributes,
                .namespaces = info.limit_namespaces,
                .namespace_uri_bytes = info.limit_namespace_uri_bytes,
                .namespace_prefix_bytes = info.limit_namespace_prefix_bytes,
                .inclusive_prefixes = info.limit_inclusive_prefixes,
                .signatures = info.limit_signatures,
                .nested_levels = info.limit_nested_levels,
                .encrypted_in_child = info.limit_encrypted_in_child,
                .certificates = info.limit_certificates,
            },
        .entity =
            {
                .entity_id = info.entity_id,
                .role = std::string(role_text(info.role)),
                .descriptor_sha256 = info.descriptor_sha256,
                .retired_keys = info.retired_keys,
            },
        .metadata_dir = info.metadata_dir,
        .metadata_max_age_seconds = info.metadata_max_age_seconds,
        .metadata_trust = info.metadata_trust,
        .metadata_trust_certificates = info.metadata_trust_certificates,
        .policy =
            {
                .verification = {.signature = info.verification_signature_policy},
                .response =
                    {
                        .signing = info.response_signing,
                        .encryption = info.response_encryption,
                        .encryption_algorithm = info.response_encryption_algorithm,
                    },
                .decryption = {.signed_only = info.decryption_signed_only},
                .checks =
                    {
                        .allow_unsolicited = info.allow_unsolicited,
                        .enforce_audience = info.enforce_audience,
                        .enforce_destination_when_signed = info.enforce_destination_when_signed,
                        .enforce_authn_statement = info.enforce_authn_statement,
                        .clock_skew_seconds = info.clock_skew_seconds,
                        .max_message_age_seconds = info.max_message_age_seconds,
                    },
            },
        .replay =
            {
                .mode = info.replay.mode,
                .contract = to_result(info.replay.contract),
            },
        .profile = {.default_name = info.profile.default_name},
        .methods = info.methods,
    };
    for (const LibraryInfo &library : info.libraries) {
        result.libraries.insert(std::make_pair(library.name, library.version));
    }
    for (const CertificateInfo &certificate : info.signing) {
        result.entity.signing.push_back(to_result(certificate));
    }
    for (const CertificateInfo &certificate : info.decryption) {
        result.entity.decryption.push_back(to_result(certificate));
    }
    for (const Endpoint &endpoint : info.endpoints) {
        result.entity.endpoints.push_back(to_result(endpoint));
    }
    for (const ProfilePeerInfo &peer : info.profile.peers) {
        result.profile.peers.insert(std::make_pair(peer.entity_id, peer.name));
    }
    for (const ProfileRulesInfo &entry : info.profile.rules) {
        result.profile.rules.insert(std::make_pair(entry.name, entry.rule_ids));
    }
    return write_result_response(id, result);
}

} // namespace json
