#include "publication.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <libxml/tree.h>

#include "build.hpp"
#include "descriptor.hpp"
#include "entity_facts.hpp"
#include "files.hpp"
#include "folder.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "metadata.hpp"
#include "profiles/profile_rules.hpp"
#include "publish_common.hpp"
#include "refusal.hpp"
#include "signature.hpp"
#include "text.hpp"
#include "times.hpp"
#include "xml/changes.hpp"
#include "xml/stream.hpp"
#include "xml/xml.hpp"
#include "json/entity_file.hpp"
#include "json/params.hpp"
#include "json/publication.hpp"

// The limits of one feed body that are not settings (section 13.5.1).
static const int64_t MAX_FEED_TAGS = 1300000;
static const int64_t MAX_FEED_EQUALS = 1300000;

// The largest verified.json and result.json of a bundle that the process reads.
static const size_t MAX_BUNDLE_JSON_BYTES = size_t{1024} * 1024;

// The stream limits of a feed, with the namespace limits of the settings.
static xml::StreamLimits feed_limits(const Limits &limits) {
    return {
        .max_bytes = static_cast<int64_t>(MAX_FEED_BYTES),
        .max_tags = MAX_FEED_TAGS,
        .max_equals = MAX_FEED_EQUALS,
        .namespace_uri_bytes = limits.namespace_uri_bytes,
        .namespace_prefix_bytes = limits.namespace_prefix_bytes,
    };
}

static std::vector<std::string> roles_of(xmlDoc *document) {
    xml::Node root = xml::root_of(document);
    std::vector<std::string> roles;
    if (root.find_child(xml::MD.IDPSSODescriptor).has_value()) {
        roles.push_back("idp");
    }
    if (root.find_child(xml::MD.SPSSODescriptor).has_value()) {
        roles.push_back("sp");
    }
    return roles;
}

static std::vector<PublishedLogo> logo_entries_of(xmlDoc *document) {
    std::vector<PublishedLogo> result;
    std::set<std::string> seen;
    for (const std::string &text : xml::logo_texts(document)) {
        std::optional<std::string> path_text = logo_path_text(text);
        if (!path_text.has_value()) {
            continue;
        }
        std::string path = logo_path(path_text.value());
        if (!seen.insert(path).second) {
            continue;
        }
        result.push_back({.path = path, .text = text});
    }
    return result;
}

// ---- feed.verify ----

// The trust decision of the source of the request: the setting feed.sources names it. A URL
// that the settings do not name is refused: a request has no trust data of its own.
static const PublicationTrust &source_trust(const FeedVerifyParams &params,
                                            const FeedContext &context) {
    auto found = context.sources.find(params.url);
    if (found == context.sources.end()) {
        throw invalid_params(ErrorDetail::NOT_PERMITTED,
                             "the url is not a feed source of the settings of the process");
    }
    return found->second;
}

// Opens the feed body `name` beneath the input folder, for one pass.
static FileDescriptor open_feed_input(const FeedContext &context, const std::string &name) {
    FileDescriptor file;
    if (open_file_beneath(context.input_dir, name, file) != FolderOpen::OK) {
        throw internal_error(
            ErrorDetail::READ,
            "the input is not a regular file that can be read beneath the feed input "
            "folder");
    }
    return file;
}

// Pass 1: the root, its signature and its validUntil. Sets `hash` to the SHA-256 of the
// body.
static std::optional<std::string> verify_feed_pass(const PublicationTrust &trust,
                                                   FileDescriptor file, const Limits &limits,
                                                   std::string &hash) {
    xml::FeedDocument feed = xml::parse_feed(std::move(file), feed_limits(limits));
    hash = feed.sha256;
    xml::Node root = xml::root_of(feed.document.get());
    if (root.name() != xml::MD.EntitiesDescriptor && root.name() != xml::MD.EntityDescriptor) {
        throw malformed_error(
            ErrorDetail::ROOT,
            "the root of the feed is not md:EntitiesDescriptor or md:EntityDescriptor");
    }
    if (trust.signature) {
        xml::register_ids(feed.document.get());
        std::optional<xml::Node> signature = root.find_one_child(xml::DSIG.Signature);
        if (!signature.has_value()) {
            throw signature_error(ErrorDetail::MISSING,
                                  "the root of the feed has no one signature");
        }
        SigningCertificates certificates = prepare_certificates(trust.certificates);
        SignatureResult result = verify_signature({
            .element = root,
            .signature = signature.value(),
            .position = ElementPosition::ROOT,
            .certificates = certificates,
            .limits = limits,
        });
        if (!is_valid_signature(result)) {
            throw signature_error(
                ErrorDetail::INVALID,
                "the signature of the feed is not valid with a pinned certificate");
        }
    }
    std::optional<std::string> text = root.attr("validUntil").transform(trim).transform(copy_text);
    std::optional<std::string> valid_until;
    if (text.has_value()) {
        if (!parse_utc_time(text.value()).has_value()) {
            throw malformed_error(ErrorDetail::VALID_UNTIL,
                                  "the validUntil of the feed is not a time in UTC");
        }
        valid_until = text.value();
    } else if (trust.require_valid_until) {
        throw malformed_error(ErrorDetail::VALID_UNTIL, "the feed has no validUntil");
    }
    feed.document.reset();
    return valid_until;
}

static std::optional<std::string> earliest_time(std::optional<std::string> current,
                                                const std::string &candidate) {
    if (!current.has_value()) {
        return candidate;
    }
    std::optional<int64_t> current_seconds = parse_utc_time(current.value());
    std::optional<int64_t> candidate_seconds = parse_utc_time(candidate);
    if (!current_seconds.has_value() || !candidate_seconds.has_value()) {
        return current;
    }
    if (candidate_seconds.value() < current_seconds.value()) {
        return candidate;
    }
    return current;
}

// The bundle of pass 2 in its stage directory, before the rename to its content address.
struct FeedStage {
    // The open stage directory and its descriptors directory.
    FileDescriptor directory;
    FileDescriptor descriptors;
    std::map<std::string, int64_t> skipped;
    // The lines of skipped.jsonl: one for each skipped descriptor.
    std::string skipped_lines;
    int64_t skipped_count = 0;
    std::map<std::string, std::string> logo_sources;
    std::string descriptors_lines;
    int64_t descriptor_count = 0;
    std::optional<PublicationInfoParams> publication;
};

// The cause to skip a descriptor of the feed.
struct SkipCause {
    std::string reason;
    std::string message;
};

// The cause to skip a descriptor of the feed before the metadata reader, or nothing. Sets
// `valid_limit` to the earliest of its own validUntil and those of the groups around it.
static std::optional<SkipCause> skip_cause(const xml::FeedEntity &item,
                                           std::optional<std::string> &valid_limit) {
    for (const std::string &text : item.group_valid_until) {
        if (!parse_utc_time(text).has_value()) {
            throw malformed_error(ErrorDetail::VALID_UNTIL,
                                  "a validUntil of the feed is not a time in UTC");
        }
        valid_limit = earliest_time(valid_limit, text);
    }
    bool own_valid_until = true;
    std::optional<std::string> own =
        xml::root_of(item.document.get()).attr("validUntil").transform(trim).transform(copy_text);
    if (own.has_value()) {
        if (parse_utc_time(own.value()).has_value()) {
            valid_limit = earliest_time(valid_limit, own.value());
        } else {
            own_valid_until = false;
        }
    }
    if (item.entity_id.empty()) {
        return SkipCause{"no_entity_id", "the descriptor has no entityID"};
    }
    if (item.entity_id.size() > MAX_ENTITY_ID_BYTES) {
        return SkipCause{"entity_id_too_long", "the entityID of the descriptor is too long"};
    }
    if (roles_of(item.document.get()).empty()) {
        return SkipCause{"no_role", "the descriptor has no IdP or SP role descriptor"};
    }
    if (item.prefix_changed) {
        return SkipCause{"prefix",
                         "the descriptor cannot keep its namespace prefixes outside the feed"};
    }
    if (!own_valid_until) {
        return SkipCause{"valid_until", "the validUntil of the descriptor is not a time in UTC"};
    }
    return std::nullopt;
}

// Adds a descriptor of the feed that is not in the bundle to the lines of skipped.jsonl
// and to the counts. No descriptor leaves the bundle with no line: the host decides what
// it does for the entity.
static void skip_descriptor(FeedStage &stage, const xml::FeedEntity &item, const SkipCause &cause) {
    std::optional<std::string> entity_id;
    if (!item.entity_id.empty() && item.entity_id.size() <= MAX_ENTITY_ID_BYTES) {
        entity_id = item.entity_id;
    }
    stage.skipped[cause.reason] = stage.skipped[cause.reason] + 1;
    stage.skipped_count = stage.skipped_count + 1;
    stage.skipped_lines += json::encode_publication_skipped_line(
        {.entity_id = entity_id, .reason = cause.reason, .message = cause.message});
}

// Writes one descriptor of the feed to the stage: its XML with the validUntil that it
// inherits (section 13.5.1), its facts and its line. A descriptor that the
// metadata reader refuses as malformed is skipped, and the feed is not refused: one
// entity cannot stop the other entities of the feed. A different refusal, for example a
// limit, stops the feed.
static void stage_descriptor(FeedStage &stage, xml::FeedEntity &item) {
    std::optional<std::string> valid_limit;
    std::optional<SkipCause> cause = skip_cause(item, valid_limit);
    if (cause.has_value()) {
        skip_descriptor(stage, item, cause.value());
        return;
    }
    if (valid_limit.has_value()) {
        xml::set_valid_until(item.document.get(), valid_limit.value());
    }
    std::string bytes = serialize(item.document.get());
    std::string descriptor_hash = sha256_hex(bytes);
    // The same bytes are in the stage with their facts already: the reader accepted them.
    if (!store_entry_exists(stage.descriptors.value, descriptor_hash + ".json")) {
        std::string facts_text;
        try {
            facts_text = json::encode_entity_file(
                entity_facts(xml::root_of(item.document.get()), item.entity_id));
        } catch (const Refusal &refusal) {
            if (refusal.reason != ErrorReason::MALFORMED) {
                throw;
            }
            skip_descriptor(stage, item,
                            {.reason = std::string(refusal_detail_text(refusal.detail)),
                             .message = refusal.message});
            return;
        }
        write_new_store_file(stage.descriptors.value,
                             {.name = descriptor_hash + ".xml", .bytes = bytes});
        write_new_store_file(stage.descriptors.value,
                             {.name = descriptor_hash + ".json", .bytes = facts_text});
    }
    std::vector<PublishedLogo> logos = logo_entries_of(item.document.get());
    for (const PublishedLogo &logo : logos) {
        stage.logo_sources[logo.path] = logo.text;
    }
    stage.descriptors_lines += json::encode_publication_descriptor_line({
        .entity_id = item.entity_id,
        .sha256 = descriptor_hash,
        .valid_until = valid_limit,
        .roles = roles_of(item.document.get()),
        .logos = std::move(logos),
    });
    stage.descriptor_count = stage.descriptor_count + 1;
}

// Pass 2: each descriptor of the feed to the stage. Returns the SHA-256 of the bytes that it
// read.
static std::string stage_descriptors(FeedStage &stage, FileDescriptor file, const Limits &limits) {
    xml::FeedReader reader = xml::open_feed_reader(std::move(file), feed_limits(limits));
    for (;;) {
        std::optional<xml::FeedEntity> next = xml::next_entity(reader);
        if (!next.has_value()) {
            break;
        }
        stage_descriptor(stage, next.value());
    }
    std::string hash = xml::finish_feed_reader(reader);
    if (reader.root_publication.has_value()) {
        stage.publication = PublicationInfoParams{
            .publisher = reader.root_publication->publisher,
            .creation_instant = reader.root_publication->creation_instant,
            .publication_id = reader.root_publication->publication_id,
        };
    }
    return hash;
}

FeedVerifyResult feed_verify_method(const FeedVerifyParams &params, const FeedContext &context) {
    const PublicationTrust &trust = source_trust(params, context);
    std::string body_hash;
    std::optional<std::string> feed_valid_until =
        verify_feed_pass(trust, open_feed_input(context, params.input), context.limits, body_hash);
    std::string verify_key = sha256_hex(json::canonical_verify_key(params.url, trust));
    std::string relative_out = "feeds/" + body_hash + "/" + verify_key;
    std::string stage_name = make_store_temporary_directory(context.store, ".verify-" + verify_key);
    try {
        FeedStage stage;
        stage.directory = make_store_directory(context.store, stage_name);
        stage.descriptors = make_store_directory(stage.directory.value, "descriptors");
        std::string final_hash =
            stage_descriptors(stage, open_feed_input(context, params.input), context.limits);
        if (final_hash != body_hash) {
            throw malformed_error(ErrorDetail::BODY_CHANGED,
                                  "the body changed between the two passes");
        }
        sync_store_directory(stage.descriptors.value, "descriptors");
        std::string descriptors_sha256 = sha256_hex(stage.descriptors_lines);
        write_store_file_atomically(
            stage.directory.value, {.name = "descriptors.jsonl", .bytes = stage.descriptors_lines});
        write_store_file_atomically(stage.directory.value,
                                    {.name = "skipped.jsonl", .bytes = stage.skipped_lines});
        write_store_file_atomically(
            stage.directory.value,
            {.name = "logos.jsonl",
             .bytes = json::encode_publication_logo_lines(stage.logo_sources)});
        std::string verified_text = json::encode_publication_verified({
            .url = params.url,
            .body_sha256 = body_hash,
            .trust = trust,
            .feed_valid_until = feed_valid_until,
            .publication = stage.publication,
            .skipped = stage.skipped,
            .skipped_sha256 = sha256_hex(stage.skipped_lines),
            .descriptor_count = stage.descriptor_count,
            .descriptors_sha256 = descriptors_sha256,
        });
        write_store_file_atomically(stage.directory.value,
                                    {.name = "verified.json", .bytes = verified_text});
        FileDescriptor body_directory = make_store_directory(context.store, "feeds/" + body_hash);
        if (store_entry_exists(body_directory.value, verify_key)) {
            // The process that made the bundle can have stopped before its sync.
            sync_store_directory(body_directory.value, verify_key);
            remove_store_tree(context.store, stage_name);
        } else {
            rename_store_entry({.directory = context.store, .name = stage_name},
                               {.directory = body_directory.value, .name = verify_key});
        }
        FileDescriptor logos;
        if (!stage.logo_sources.empty()) {
            logos = make_store_directory(context.store, "logos");
        }
        for (const auto &[path, text] : stage.logo_sources) {
            if (!store_entry_exists(logos.value, path + ".source")) {
                // Not write_new_store_file: the name must not have a part of the text after a
                // stop, because a file that exists is not written again.
                write_store_file_atomically(logos.value, {.name = path + ".source", .bytes = text});
            }
        }
        return {
            .version = 1,
            .body_sha256 = body_hash,
            .verify_key = verify_key,
            .out = relative_out,
            .descriptor_count = stage.descriptor_count,
            .descriptors_sha256 = descriptors_sha256,
            .skipped_count = stage.skipped_count,
            .verified_sha256 = sha256_hex(verified_text),
            .feed_valid_until = feed_valid_until,
        };
    } catch (...) {
        remove_store_tree(context.store, stage_name);
        throw;
    }
}

// ---- descriptor.sign ----

// A refusal for an entry of the store that the request names and that is not there.
static Refusal missing_store_entry(const std::string &what) {
    return invalid_params(ErrorDetail::MISSING, "the store has no " + what);
}

// The MDRPI values of the request with the publisher of the settings. The request has the
// publication_id and the creation_instant only if the process has mdrpi.publisher.
static std::optional<MdrpiParams> mdrpi_of(const DescriptorSignParams &params,
                                           const PublishContext &context) {
    bool has_values = params.publication_id.has_value() || params.creation_instant.has_value();
    if (!context.mdrpi_publisher.has_value()) {
        if (has_values) {
            throw invalid_params(
                ErrorDetail::NOT_PERMITTED,
                "the process has no mdrpi.publisher: a request has no publication_id "
                "and no creation_instant");
        }
        return std::nullopt;
    }
    if (!params.publication_id.has_value()) {
        throw json::missing_parameter("publication_id");
    }
    if (!params.creation_instant.has_value()) {
        throw json::missing_parameter("creation_instant");
    }
    return MdrpiParams{
        .publisher = context.mdrpi_publisher.value(),
        .creation_instant = params.creation_instant.value(),
        .publication_id = params.publication_id.value(),
    };
}

// The validUntil of the signed descriptor: the earliest of `now` and the period of the
// settings, the end of the publisher certificate, and the validUntil of the descriptor in the
// store (the earliest of the feed, section 13.5.1). Refuses a certificate that is not valid at
// `now` and a validity that is not after `now`.
static std::string effective_valid_until(const DescriptorSignParams &params,
                                         const PublishContext &context,
                                         std::optional<int64_t> descriptor_valid_until) {
    std::optional<int64_t> not_before = parse_utc_time(context.certificate.not_before);
    std::optional<int64_t> not_after = parse_utc_time(context.certificate.not_after);
    if (!not_before.has_value() || !not_after.has_value()) {
        throw malformed_error(ErrorDetail::CERTIFICATE,
                              "the publisher certificate has no validity time");
    }
    if (params.now < not_before.value() || params.now >= not_after.value()) {
        throw condition_error(ConditionCheck::VALID_UNTIL,
                              "the publisher certificate is not valid at now");
    }
    int64_t effective = std::min(params.now + context.max_validity_seconds, not_after.value());
    if (descriptor_valid_until.has_value()) {
        effective = std::min(effective, descriptor_valid_until.value());
    }
    if (effective <= params.now) {
        throw condition_error(ConditionCheck::VALID_UNTIL,
                              "the effective validUntil is not after now");
    }
    return utc_seconds_text(effective);
}

// The descriptor of the store that the request names, checked against its content address.
static std::string read_store_descriptor(const DescriptorSignParams &params,
                                         const PublishContext &context, const std::string &bundle) {
    std::string name = bundle + "/descriptors/" + params.descriptor_sha256 + ".xml";
    FileDescriptor file;
    if (open_file_beneath(context.store, name, file) != FolderOpen::OK) {
        throw missing_store_entry("descriptor " + params.descriptor_sha256 + " in the bundle");
    }
    std::optional<std::string> bytes = read_store_file(context.store, name, MAX_METADATA_BYTES);
    if (!bytes.has_value()) {
        throw limit_error(ErrorDetail::DESCRIPTOR_TOO_LARGE, "the descriptor is larger than 1 MiB");
    }
    if (sha256_hex(bytes.value()) != params.descriptor_sha256) {
        throw internal_error(ErrorDetail::DESCRIPTOR_HASH,
                             "the descriptor of the store does not have its content address");
    }
    return bytes.value();
}

// The changes of section 13.5.2 before the signature: validUntil, the logos, the MDRPI
// publication and the conformance claims. Returns the removed publication and sets `eidas`
// if a computed claim has eidas.
static std::optional<PublicationInfoParams> change_descriptor(xmlDoc *document,
                                                              const std::string &valid_until,
                                                              const SignInputs &inputs,
                                                              bool &eidas) {
    xml::prepare_descriptor(document, valid_until);
    if (inputs.assets_base_url.has_value()) {
        const std::string &base_url = inputs.assets_base_url.value();
        xml::replace_logos(document, [&base_url](const std::string &text) {
            std::optional<std::string> path_text = logo_path_text(text);
            if (!path_text.has_value()) {
                return std::optional<std::string>();
            }
            return std::optional<std::string>(base_url + logo_path(path_text.value()));
        });
    }
    std::optional<PublicationInfoParams> removed;
    if (inputs.mdrpi.has_value()) {
        xml::PublicationValues ours = {
            .publisher = inputs.mdrpi->publisher,
            .creation_instant = inputs.mdrpi->creation_instant,
            .publication_id = inputs.mdrpi->publication_id,
        };
        std::optional<xml::PublicationValues> source;
        if (inputs.feed_publication.has_value()) {
            source = xml::PublicationValues{
                .publisher = inputs.feed_publication->publisher,
                .creation_instant = inputs.feed_publication->creation_instant,
                .publication_id = inputs.feed_publication->publication_id,
            };
        }
        std::optional<xml::PublicationValues> gone = xml::add_publication(document, ours, source);
        if (gone.has_value()) {
            removed = PublicationInfoParams{
                .publisher = gone->publisher,
                .creation_instant = gone->creation_instant,
                .publication_id = gone->publication_id,
            };
        }
    }
    xml::remove_conformance_claims(document);
    xml::Node root_node = xml::root_of(document);
    eidas = false;
    for (Role role : {Role::IDP, Role::SP}) {
        const xml::Name &role_name =
            role == Role::IDP ? xml::MD.IDPSSODescriptor : xml::MD.SPSSODescriptor;
        if (saml2_role_elements(root_node, role_name).empty()) {
            continue;
        }
        RoleDescriptor read = read_role_descriptor(root_node, role);
        std::vector<std::string> profiles;
        for (profiles::Profile profile : profiles::peer_metadata_conformance(root_node, read)) {
            profiles.emplace_back(profiles::name(profile));
            eidas = eidas || profile == profiles::EIDAS;
        }
        xml::add_conformance_claim(document, role, profiles);
    }
    return removed;
}

DescriptorSignResult descriptor_sign_method(const DescriptorSignParams &params,
                                            const PublishContext &context) {
    SignInputs inputs = {
        .assets_base_url = context.assets_base_url,
        .certificate_sha256 = context.certificate.sha256,
        .descriptor_sha256 = params.descriptor_sha256,
        .feed_publication = std::nullopt,
        .mdrpi = mdrpi_of(params, context),
    };
    std::string bundle = "feeds/" + params.body_sha256 + "/" + params.verify_key;
    std::optional<std::string> verified_text =
        read_store_file(context.store, bundle + "/verified.json", MAX_BUNDLE_JSON_BYTES);
    if (!verified_text.has_value()) {
        throw missing_store_entry("feed bundle " + bundle);
    }
    VerifiedBundle verified = json::decode_verified_bundle(verified_text.value());
    if (verified.body_sha256 != params.body_sha256) {
        throw internal_error(ErrorDetail::BODY_HASH,
                             "verified.json of the bundle names another body");
    }
    inputs.feed_publication = verified.publication;
    std::string input = read_store_descriptor(params, context, bundle);

    xml::Doc document = xml::parse(input, MAX_METADATA_BYTES, context.limits);
    xml::Node root = xml::root_of(document.get());
    std::string entity_id = root.attr("entityID").transform(trim).transform(copy_text).value_or("");
    if (entity_id.empty()) {
        throw malformed_error(ErrorDetail::ENTITY_ID, "the descriptor has no entityID");
    }
    std::optional<int64_t> descriptor_valid_until;
    std::optional<std::string> own = root.attr("validUntil").transform(trim).transform(copy_text);
    if (own.has_value()) {
        descriptor_valid_until = parse_utc_time(own.value());
        if (!descriptor_valid_until.has_value()) {
            throw malformed_error(ErrorDetail::VALID_UNTIL,
                                  "the validUntil of the descriptor is not a time in UTC");
        }
    }
    inputs.valid_until = effective_valid_until(params, context, descriptor_valid_until);
    std::vector<PublishedLogo> logos = logo_entries_of(document.get());
    bool eidas = false;
    std::optional<PublicationInfoParams> removed =
        change_descriptor(document.get(), inputs.valid_until, inputs, eidas);
    // The method of the table of section 13.4.3: the publisher key and the computed claims.
    inputs.signature_method = descriptor_signature_method(context.key, eidas);
    xmlNode *signature =
        signature_template(document.get(), {.method = inputs.signature_method, .uri = ""});
    xml::put_root_signature(document.get(), signature);
    sign_template(signature, context.key, context.certificate);
    std::string signed_bytes = serialize(document.get());
    check_metadata_document(
        {.bytes = signed_bytes, .entity_id = entity_id, .trust = {context.certificate}},
        context.limits);
    std::string signed_sha256 = sha256_hex(signed_bytes);
    EntityFacts facts = entity_facts(xml::root_of(document.get()), entity_id);
    std::string sidecar = json::encode_descriptor_sign_sidecar(
        {
            .signed_sha256 = signed_sha256,
            .valid_until = inputs.valid_until,
            .certificate_sha256 = context.certificate.sha256,
            .certificate_not_after = context.certificate.not_after,
            .removed_publication = removed,
            .logos = std::move(logos),
        },
        facts);
    std::string sign_inputs_key = sha256_hex(json::canonical_sign_inputs(inputs));
    std::string relative_out = "signatures/" + params.descriptor_sha256 + "/" + sign_inputs_key;
    FileDescriptor out = make_store_directory(context.store, relative_out);
    DescriptorSignResult result = {
        .version = 1,
        .descriptor_sha256 = params.descriptor_sha256,
        .certificate_sha256 = context.certificate.sha256,
        .sign_inputs_key = sign_inputs_key,
        .out = relative_out,
        .signed_sha256 = signed_sha256,
        .valid_until = inputs.valid_until,
        .result_sha256 = sha256_hex(sidecar),
    };
    // A bundle at the same signing inputs is reused: the signature value of a new run can be
    // different (RSA-PSS and ECDSA have a random part).
    std::optional<std::string> existing_signed =
        read_store_file(out.value, "signed.xml", MAX_METADATA_BYTES);
    std::optional<std::string> existing_result =
        read_store_file(out.value, "result.json", MAX_BUNDLE_JSON_BYTES);
    if (existing_signed.has_value() && existing_result.has_value()) {
        // The process that made the bundle can have stopped before its sync.
        sync_store_directory(out.value, relative_out);
        result.signed_sha256 = sha256_hex(existing_signed.value());
        result.result_sha256 = sha256_hex(existing_result.value());
        return result;
    }
    write_store_file_atomically(out.value, {.name = "signed.xml", .bytes = signed_bytes});
    write_store_file_atomically(out.value, {.name = "result.json", .bytes = sidecar});
    return result;
}
