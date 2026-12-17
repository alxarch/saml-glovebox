// The results of process.describe, metadata.sign and the create methods (encode.hpp).
#include <cstdint>
#include <string>
#include <vector>

#include "encode.hpp"
#include "results.hpp"

namespace json {

// ---- The create methods ----

// The shape `EncodedMessage`.
std::string encode_encoded_message(const std::string &id, const EncodedMessage &message) {
    const MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *result = yyjson_mut_obj(doc);
    put_text(doc, result, "id", message.id);
    put_text(doc, result, "issue_instant", message.issue_instant);
    put_text(doc, result, "binding", binding_text(message.binding));
    put_text(doc, result, "destination", message.destination);
    put_text(doc, result, "form_field", message.form_field);
    put_optional_text(doc, result, "encoded", message.encoded);
    put_optional_text(doc, result, "query", message.query);
    if (message.assertion_ids.has_value()) {
        put_texts(doc, result, "assertion_ids", message.assertion_ids.value());
    }
    put_optional_bool(doc, result, "encrypted", message.encrypted);
    return result_response(doc, id, result);
}

// ---- metadata.sign ----

std::string encode_self_metadata(const std::string &id, const SelfMetadata &metadata) {
    const MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *result = yyjson_mut_obj(doc);
    put_text(doc, result, "xml", metadata.xml);
    put_text(doc, result, "valid_until", metadata.valid_until);
    put_text(doc, result, "sha256", metadata.sha256);
    return result_response(doc, id, result);
}

// ---- process.describe ----

// Adds the member `name` with the value `value` at the end of `object`. The name is text
// of the process, not a text constant, so the document gets a copy of it.
static void put_named(yyjson_mut_doc *doc, yyjson_mut_val *object, const std::string &name,
                      yyjson_mut_val *value) {
    yyjson_mut_obj_add(object, text_value(doc, name), value);
}

// One member for each library: its name, with its version as the value.
static yyjson_mut_val *libraries_value(yyjson_mut_doc *doc,
                                       const std::vector<LibraryInfo> &libraries) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    for (const LibraryInfo &library : libraries) {
        put_named(doc, object, library.name, text_value(doc, library.version));
    }
    return object;
}

static yyjson_mut_val *limits_value(yyjson_mut_doc *doc, const ProcessInfo &info) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_integer(doc, object, "request_ms", info.limit_request_ms);
    put_unsigned(doc, object, "request_bytes", info.limit_request_bytes);
    put_unsigned(doc, object, "response_bytes", info.limit_response_bytes);
    put_unsigned(doc, object, "message_bytes", info.limit_message_bytes);
    put_integer(doc, object, "elements", info.limit_elements);
    put_integer(doc, object, "attributes", info.limit_attributes);
    put_integer(doc, object, "namespaces", info.limit_namespaces);
    put_integer(doc, object, "namespace_uri_bytes", info.limit_namespace_uri_bytes);
    put_integer(doc, object, "namespace_prefix_bytes", info.limit_namespace_prefix_bytes);
    put_integer(doc, object, "inclusive_prefixes", info.limit_inclusive_prefixes);
    put_integer(doc, object, "signatures", info.limit_signatures);
    put_integer(doc, object, "nested_levels", info.limit_nested_levels);
    put_integer(doc, object, "encrypted_in_child", info.limit_encrypted_in_child);
    put_integer(doc, object, "certificates", info.limit_certificates);
    return object;
}

static yyjson_mut_val *certificates_value(yyjson_mut_doc *doc,
                                          const std::vector<CertificateInfo> &certificates) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const CertificateInfo &certificate : certificates) {
        yyjson_mut_val *object = yyjson_mut_obj(doc);
        put_text(doc, object, "sha256", certificate.sha256);
        put_text(doc, object, "certificate", certificate.certificate);
        put_text(doc, object, "not_after", certificate.not_after);
        put_bool(doc, object, "has_key", certificate.has_key);
        yyjson_mut_arr_append(array, object);
    }
    return array;
}

static yyjson_mut_val *entity_value(yyjson_mut_doc *doc, const ProcessInfo &info) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "entity_id", info.entity_id);
    put_text(doc, object, "role", role_text(info.role));
    put_texts(doc, object, "conforms_to", info.conforms_to);
    put_text(doc, object, "descriptor_sha256", info.descriptor_sha256);
    put_value(doc, object, "signing", certificates_value(doc, info.signing));
    put_value(doc, object, "decryption", certificates_value(doc, info.decryption));
    put_unsigned(doc, object, "retired_keys", info.retired_keys);
    yyjson_mut_val *endpoints = yyjson_mut_arr(doc);
    for (const Endpoint &endpoint : info.endpoints) {
        yyjson_mut_arr_append(endpoints, endpoint_value(doc, endpoint));
    }
    put_value(doc, object, "endpoints", endpoints);
    return object;
}

static yyjson_mut_val *policy_value(yyjson_mut_doc *doc, const ProcessInfo &info) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);

    yyjson_mut_val *verification = yyjson_mut_obj(doc);
    put_text(doc, verification, "signature", info.verification_signature_policy);
    put_value(doc, object, "verification", verification);

    yyjson_mut_val *response = yyjson_mut_obj(doc);
    put_text(doc, response, "signing", info.response_signing);
    put_text(doc, response, "encryption", info.response_encryption);
    put_text(doc, response, "encryption_algorithm", info.response_encryption_algorithm);
    put_value(doc, object, "response", response);

    yyjson_mut_val *decryption = yyjson_mut_obj(doc);
    put_bool(doc, decryption, "signed_only", info.decryption_signed_only);
    put_value(doc, object, "decryption", decryption);

    yyjson_mut_val *checks = yyjson_mut_obj(doc);
    put_bool(doc, checks, "allow_unsolicited", info.allow_unsolicited);
    put_bool(doc, checks, "enforce_audience", info.enforce_audience);
    put_bool(doc, checks, "enforce_destination_when_signed", info.enforce_destination_when_signed);
    put_bool(doc, checks, "enforce_authn_statement", info.enforce_authn_statement);
    put_integer(doc, checks, "clock_skew_seconds", info.clock_skew_seconds);
    put_integer(doc, checks, "max_message_age_seconds", info.max_message_age_seconds);
    put_value(doc, object, "checks", checks);
    return object;
}

// The startup interlock of the gate: the mode, then the fields of the contract.
static yyjson_mut_val *replay_report_value(yyjson_mut_doc *doc, const ReplayReport &replay) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "mode", replay.mode);
    put_replay_contract(doc, object, replay.contract);
    return object;
}

static yyjson_mut_val *profile_value(yyjson_mut_doc *doc, const ProfileInfo &profile) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "default", profile.default_name);
    // One member for each peer: its entity ID, with the name of its profile as the value.
    yyjson_mut_val *peers = yyjson_mut_obj(doc);
    for (const ProfilePeerInfo &peer : profile.peers) {
        put_named(doc, peers, peer.entity_id, text_value(doc, peer.name));
    }
    put_value(doc, object, "peers", peers);
    // One member for each profile: its name, with the IDs of its rules as the value.
    yyjson_mut_val *rules = yyjson_mut_obj(doc);
    for (const ProfileRulesInfo &entry : profile.rules) {
        put_named(doc, rules, entry.name, texts_value(doc, entry.rule_ids));
    }
    put_value(doc, object, "rules", rules);
    return object;
}

std::string encode_process_info(const std::string &id, const ProcessInfo &info) {
    const MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *result = yyjson_mut_obj(doc);
    put_text(doc, result, "name", info.name);
    put_text(doc, result, "version", info.version);
    put_text(doc, result, "interface", info.interface);
    put_text(doc, result, "mode", info.mode);
    put_value(doc, result, "libraries", libraries_value(doc, info.libraries));
    put_value(doc, result, "limits", limits_value(doc, info));
    if (info.has_entity) {
        put_value(doc, result, "entity", entity_value(doc, info));
    }
    put_text(doc, result, "metadata_dir", info.metadata_dir);
    put_integer(doc, result, "metadata_max_age_seconds", info.metadata_max_age_seconds);
    put_text(doc, result, "metadata_trust", info.metadata_trust);
    put_unsigned(doc, result, "metadata_trust_certificates", info.metadata_trust_certificates);
    put_value(doc, result, "policy", policy_value(doc, info));
    put_value(doc, result, "replay", replay_report_value(doc, info.replay));
    put_value(doc, result, "profile", profile_value(doc, info.profile));
    put_texts(doc, result, "methods", info.methods);
    return result_response(doc, id, result);
}

} // namespace json
