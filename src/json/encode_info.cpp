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
    // The fixed limits, then the limits of the settings of the mode.
    for (const auto &[name, value] : info.fixed_limits) {
        put_named(doc, object, name, yyjson_mut_uint(doc, value));
    }
    for (const auto &[name, value] : info.setting_limits) {
        put_named(doc, object, name, yyjson_mut_sint(doc, value));
    }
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

// The policy of the settings of the mode: the verification of a response and its checks
// for sp, the responses that the process builds for idp.
static yyjson_mut_val *policy_value(yyjson_mut_doc *doc, const ProcessInfo &info) {
    const bool sp = info.mode == "sp";
    yyjson_mut_val *object = yyjson_mut_obj(doc);

    if (sp) {
        yyjson_mut_val *verification = yyjson_mut_obj(doc);
        put_text(doc, verification, "signature", info.verification_signature_policy);
        put_value(doc, object, "verification", verification);
    } else {
        yyjson_mut_val *response = yyjson_mut_obj(doc);
        put_text(doc, response, "signing", info.response_signing);
        put_text(doc, response, "encryption", info.response_encryption);
        put_text(doc, response, "encryption_algorithm", info.response_encryption_algorithm);
        put_value(doc, object, "response", response);
    }

    yyjson_mut_val *decryption = yyjson_mut_obj(doc);
    put_bool(doc, decryption, "signed_only", info.decryption_signed_only);
    put_value(doc, object, "decryption", decryption);

    yyjson_mut_val *checks = yyjson_mut_obj(doc);
    if (sp) {
        put_bool(doc, checks, "allow_unsolicited", info.allow_unsolicited);
        put_bool(doc, checks, "enforce_audience", info.enforce_audience);
    }
    put_bool(doc, checks, "enforce_destination_when_signed", info.enforce_destination_when_signed);
    if (sp) {
        put_bool(doc, checks, "enforce_authn_statement", info.enforce_authn_statement);
    }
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

static void put_list_if_present(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                                const std::optional<std::vector<std::string>> &words) {
    if (words.has_value()) {
        put_texts(doc, object, name, words.value());
    }
}

// A rule that is not in force has no member, as in the settings file.
static yyjson_mut_val *restriction_rules_value(yyjson_mut_doc *doc,
                                               const RestrictionRulesInfo &rules) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_list_if_present(doc, object, "signature_algorithms", rules.signature_algorithms);
    put_list_if_present(doc, object, "digest_algorithms", rules.digest_algorithms);
    put_list_if_present(doc, object, "encryption_algorithms", rules.encryption_algorithms);
    put_list_if_present(doc, object, "key_transport_algorithms", rules.key_transport_algorithms);
    put_optional_text(doc, object, "signature_policy", rules.signature_policy);
    put_list_if_present(doc, object, "require", rules.require);
    return object;
}

static yyjson_mut_val *restrictions_value(yyjson_mut_doc *doc,
                                          const RestrictionsInfo &restrictions) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_value(doc, object, "default", restriction_rules_value(doc, restrictions.default_rules));
    // One member for each peer: its entity ID, with its rules as the value.
    yyjson_mut_val *peers = yyjson_mut_obj(doc);
    for (const RestrictionPeerInfo &peer : restrictions.peers) {
        put_named(doc, peers, peer.entity_id, restriction_rules_value(doc, peer.rules));
    }
    put_value(doc, object, "peers", peers);
    return object;
}

static yyjson_mut_val *feed_sources_value(yyjson_mut_doc *doc,
                                          const std::vector<FeedSourceInfo> &sources) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const FeedSourceInfo &source : sources) {
        yyjson_mut_val *object = yyjson_mut_obj(doc);
        put_text(doc, object, "url", source.url);
        put_text(doc, object, "mode", source.mode);
        put_texts(doc, object, "certificate_sha256", source.certificate_sha256);
        yyjson_mut_val *certificates = yyjson_mut_arr(doc);
        for (const FeedCertificateInfo &certificate : source.certificates) {
            yyjson_mut_val *item = yyjson_mut_obj(doc);
            put_text(doc, item, "sha256", certificate.sha256);
            put_text(doc, item, "not_after", certificate.not_after);
            yyjson_mut_arr_append(certificates, item);
        }
        put_value(doc, object, "certificates", certificates);
        put_bool(doc, object, "require_valid_until", source.require_valid_until);
        yyjson_mut_arr_append(array, object);
    }
    return array;
}

// The peer metadata of the sp, idp and peers modes.
static void put_peer_metadata(yyjson_mut_doc *doc, yyjson_mut_val *result,
                              const ProcessInfo &info) {
    put_text(doc, result, "metadata_dir", info.metadata_dir);
    put_integer(doc, result, "metadata_max_age_seconds", info.metadata_max_age_seconds);
    put_text(doc, result, "metadata_trust", info.metadata_trust);
    put_unsigned(doc, result, "metadata_trust_certificates", info.metadata_trust_certificates);
    put_list_if_present(doc, result, "metadata_signature_algorithms",
                        info.metadata_algorithms.signature_algorithms);
    put_list_if_present(doc, result, "metadata_digest_algorithms",
                        info.metadata_algorithms.digest_algorithms);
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
    yyjson_mut_val *sandbox = yyjson_mut_obj(doc);
    put_bool(doc, sandbox, "system_calls", info.sandbox_system_calls);
    put_bool(doc, sandbox, "files", info.sandbox_files);
    put_value(doc, result, "sandbox", sandbox);
    if (info.mode == "feed") {
        put_value(doc, result, "sources", feed_sources_value(doc, info.feed_sources));
        put_text(doc, result, "input_dir", info.feed_input_dir);
        put_text(doc, result, "store_dir", info.store_dir);
    } else if (info.mode == "publish") {
        yyjson_mut_val *certificates = certificates_value(doc, info.publisher);
        put_value(doc, result, "publisher", yyjson_mut_arr_get_first(certificates));
        put_text(doc, result, "store_dir", info.store_dir);
        put_optional_text(doc, result, "mdrpi_publisher", info.mdrpi_publisher);
        put_optional_text(doc, result, "assets_base_url", info.assets_base_url);
        put_integer(doc, result, "max_validity_seconds", info.publish_max_validity_seconds);
    } else if (info.mode == "peers") {
        put_peer_metadata(doc, result, info);
        put_value(doc, result, "profile", profile_value(doc, info.profile));
    } else {
        put_value(doc, result, "entity", entity_value(doc, info));
        put_peer_metadata(doc, result, info);
        put_value(doc, result, "policy", policy_value(doc, info));
        put_value(doc, result, "replay", replay_report_value(doc, info.replay));
        put_value(doc, result, "profile", profile_value(doc, info.profile));
        put_value(doc, result, "restrictions", restrictions_value(doc, info.restrictions));
    }
    put_texts(doc, result, "methods", info.methods);
    return result_response(doc, id, result);
}

} // namespace json
