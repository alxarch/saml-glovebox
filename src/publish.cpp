// `saml-glovebox publish`: stage B of the publication. SPECIFICATION.md, sections 13.5.6
// to 13.5.10.
//
//     saml-glovebox publish --request FILE --downloads DIR --verified DIR --key FILE
//                    --certificate FILE --out DIR [--channel NAME ...]
//
// Makes the manifest of each channel from the verified directories of stage A. It reads no
// feed. More than one process can run at the same time for different channels: each channel
// has its own lock, and the signature of one descriptor is made under the lock of its place
// in the store, so that two processes do not sign it two times.
#include "publish.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "build.hpp"
#include "entity_facts.hpp"
#include "files.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "log.hpp"
#include "metadata.hpp"
#include "publish_common.hpp"
#include "refusal.hpp"
#include "version.hpp"
#include "xml/changes.hpp"
#include "xml/stream.hpp"
#include "xml/xml.hpp"
#include "json/entity_file.hpp"
#include "json/publish.hpp"

// The JSON files of the host and of stage A.
static const size_t MAX_SMALL_FILE_BYTES = size_t{1024} * 1024;
static const size_t MAX_ENTITIES_BYTES = size_t{256} * 1024 * 1024;
// The version of the changes of section 13.5.7 in this code. A change of the rules increments
// it, and each descriptor gets a new signature.
static const int64_t RULES_VERSION = 2;

// ---- The publisher key ----

struct Publisher {
    PrivateKey key;
    Certificate certificate;
    SignatureMethod method = SignatureMethod::RSA_SHA256;
    Time not_after;
    SigningInputs inputs;
    // The first 16 digits of the SHA-256 of the signing inputs: a part of the name of each
    // place in the store.
    std::string inputs_key;
};

static Publisher load_publisher(const Publish &command, const PublishSettings &settings) {
    std::vector<PrivateKey> keys = load_private_keys({command.key});
    std::vector<Certificate> certificates = load_certificate_files({command.certificate});
    if (keys.size() != 1 || certificates.size() != 1 ||
        !key_matches_certificate(keys[0], certificates[0])) {
        throw StartError{"the publisher key is not the key of the publisher certificate"};
    }
    std::optional<Time> not_before = parse_time(certificates[0].not_before);
    std::optional<Time> not_after = parse_time(certificates[0].not_after);
    if (!not_before.has_value()) {
        throw StartError{"the start of the validity of the publisher certificate cannot be read"};
    }
    if (!not_after.has_value()) {
        throw StartError{"the end of the validity of the publisher certificate cannot be read"};
    }
    // A certificate with no positive remaining validity would cap each descriptor at the
    // present time, and the selection would drop it. Refuse the run instead of turning the
    // channel into an empty one.
    if (command.now < not_before.value() || command.now >= not_after.value()) {
        throw StartError{"the publisher certificate is not valid at the time of the run"};
    }
    Publisher publisher = {
        .key = std::move(keys[0]),
        .certificate = certificates[0],
        .not_after = not_after.value(),
        .inputs =
            {
                .certificate_sha256 = certificates[0].sha256,
                .mdrpi_publisher = settings.mdrpi_publisher,
                .rules_version = RULES_VERSION,
            },
    };
    Pkey public_key = certificate_public_key(publisher.certificate);
    if (public_key != nullptr && EVP_PKEY_get_base_id(public_key.get()) == EVP_PKEY_EC) {
        publisher.method = SignatureMethod::ECDSA_SHA256;
    }
    std::string inputs_text = publisher.inputs.certificate_sha256 + "\n" +
                              settings.mdrpi_publisher.value_or("") + "\n" +
                              std::to_string(RULES_VERSION);
    publisher.inputs_key = sha256_hex(inputs_text).substr(0, 16);
    return publisher;
}

// ---- The downloads and the verified directories ----

// True if `first` was confirmed after `second`: the order of the bodies of a source.
static bool newer_first(const Body &first, const Body &second) {
    return first.confirmed_at > second.confirmed_at;
}

// The bodies of a source, the newest confirmed_at first. Empty if the directory of the
// source does not exist or is for a different URL.
static std::vector<Body> list_bodies(const std::string &downloads, const FeedSource &source) {
    std::vector<Body> bodies;
    std::string directory = join(downloads, sha256_hex(source.url));
    std::string source_path = join(directory, "source.json");
    std::optional<std::string> source_json = read_limited(source_path, MAX_SMALL_FILE_BYTES);
    if (!source_json.has_value()) {
        return bodies;
    }
    try {
        if (json::decode_source_url(source_json.value(), source_path) != source.url) {
            log_event("warning", "source_url",
                      {{.name = "url", .text = source.url},
                       {.name = "message", .text = "source.json is for a different URL"}});
            return bodies;
        }
    } catch (const Refusal &refusal) {
        log_event(
            "warning", "source_json",
            {{.name = "url", .text = source.url}, {.name = "message", .text = refusal.message}});
        return bodies;
    }
    std::string body_directory = join(directory, "bodies");
    for (const std::string &name : list_directory(body_directory)) {
        if (name.size() != 64 + 5 || !name.ends_with(".json") ||
            !is_sha256_hex(name.substr(0, 64))) {
            continue;
        }
        std::string body_path = join(body_directory, name);
        std::optional<std::string> text = read_limited(body_path, MAX_SMALL_FILE_BYTES);
        if (!text.has_value()) {
            continue;
        }
        try {
            Body body = json::decode_body(text.value(), body_path);
            body.hash = {.hex = name.substr(0, 64)};
            body.path = join(body_directory, body.hash.hex + ".xml");
            bodies.push_back(body);
        } catch (const Refusal &refusal) {
            log_event("warning", "body_json",
                      {{.name = "url", .text = source.url},
                       {.name = "body", .text = name.substr(0, 64)},
                       {.name = "message", .text = refusal.message}});
        }
    }
    std::stable_sort(bodies.begin(), bodies.end(), newer_first);
    return bodies;
}

// The body that a source uses in this run, with the header of its verified directory.
struct SourceBody {
    Body body;
    VerifiedBody verified;
    bool newest = true;
};

// The newest body of the source that stage A verified with the trust settings of the
// request, and that is still in its limits: confirmed_at + max_stale and the validUntil of
// the feed are after `now`. Nothing if no body is usable.
static std::optional<SourceBody> usable_body(const FeedSource &source,
                                             const std::vector<Body> &bodies,
                                             const std::string &verified, Time now) {
    TrustRecord trust = trust_record(source);
    for (size_t i = 0; i < bodies.size(); i++) {
        const Body &body = bodies[i];
        if (body.confirmed_at + source.max_stale <= now) {
            continue;
        }
        std::string verified_path = join(join(verified, body.hash.hex), "verified.json");
        std::optional<std::string> text = read_limited(verified_path, MAX_SMALL_FILE_BYTES);
        if (!text.has_value()) {
            continue;
        }
        try {
            VerifiedBody header = json::decode_verified(text.value(), verified_path);
            if (!(header.trust == trust) || header.url != source.url ||
                !(header.body == body.hash)) {
                continue;
            }
            if (header.feed_valid_until.has_value() && header.feed_valid_until.value() <= now) {
                continue;
            }
            return SourceBody{.body = body, .verified = header, .newest = i == 0};
        } catch (const Refusal &refusal) {
            log_event("warning", "verified_json",
                      {{.name = "url", .text = source.url},
                       {.name = "body", .text = body.hash.hex},
                       {.name = "message", .text = refusal.message}});
        }
    }
    return std::nullopt;
}

// ---- Selection ----

// The selected descriptor of one entity of a channel.
struct Selected {
    std::string entity_id;
    DescriptorHash hash;
    // The index of its source in the channel.
    size_t source = 0;
    Time valid_until;
    // The logo texts with a path of the descriptor, from entities.jsonl of its verified body.
    std::vector<std::string> logo_texts;
    // The logos key of the place of the descriptor, for a channel with assets_base_url and a
    // descriptor with a logo that has a path (section 13.5.14). Change 7 is made only with it.
    std::optional<std::string> logos_key;
};

// The earliest of a time and an optional limit.
static Time earliest(Time time, std::optional<Time> limit) {
    if (limit.has_value() && limit.value() < time) {
        return limit.value();
    }
    return time;
}

// The input of the descriptor selection of one channel.
struct SelectionInput {
    const Channel &channel;
    const std::vector<SourceBody> &bodies;
    const std::vector<std::vector<VerifiedEntity>> &entities;
    const PublishRequest &request;
    const Publisher &publisher;
    Time now;
};

// The selection of section 13.5.6: for each entity, the descriptor of the source with the
// highest priority, then the lowest descriptor hash, then the first source of the channel. A
// source whose omit list names the entity gives no descriptor for it.
static std::map<std::string, Selected> select_descriptors(const SelectionInput &input,
                                                          std::map<std::string, int64_t> &skipped) {
    const Channel &channel = input.channel;
    const std::vector<SourceBody> &bodies = input.bodies;
    const std::vector<std::vector<VerifiedEntity>> &entities = input.entities;
    const PublishRequest &request = input.request;
    const Publisher &publisher = input.publisher;
    const Time now = input.now;
    std::map<std::string, Selected> best;
    for (size_t index = 0; index < channel.sources.size(); index++) {
        const ChannelSource &channel_source = channel.sources[index];
        const SourceBody &body = bodies[index];
        const FeedSource &source = source_of(request, channel_source.url);
        std::set<std::string> omit(channel_source.omit.begin(), channel_source.omit.end());
        for (const VerifiedEntity &entity : entities[index]) {
            if (omit.contains(entity.entity_id)) {
                continue;
            }
            Time valid_until = now + request.settings.valid_for;
            valid_until = earliest(valid_until, entity.valid_limit);
            valid_until = earliest(valid_until, body.verified.feed_valid_until);
            valid_until = earliest(valid_until, body.body.confirmed_at + source.max_stale);
            valid_until = earliest(valid_until, publisher.not_after);
            Selected offer = {
                .entity_id = entity.entity_id,
                .hash = entity.hash,
                .source = index,
                .valid_until = valid_until,
                .logo_texts = entity.logos,
            };
            std::map<std::string, Selected>::iterator found = best.find(entity.entity_id);
            if (found == best.end()) {
                best[entity.entity_id] = offer;
                continue;
            }
            const Selected &current = found->second;
            double offer_priority = channel_source.priority;
            double current_priority = channel.sources[current.source].priority;
            bool better = offer_priority > current_priority ||
                          (offer_priority == current_priority &&
                           (offer.hash.hex < current.hash.hex ||
                            (offer.hash == current.hash && offer.source < current.source)));
            if (better) {
                found->second = offer;
            }
        }
        for (const std::pair<const std::string, int64_t> &item : body.verified.skipped) {
            skipped[item.first] = skipped[item.first] + item.second;
        }
    }
    std::map<std::string, Selected> selected;
    for (const std::pair<const std::string, Selected> &item : best) {
        if (item.second.valid_until <= now) {
            skipped["expired"] = skipped["expired"] + 1;
            continue;
        }
        selected[item.first] = item.second;
    }
    return selected;
}

// The logos key of each selected descriptor with a logo that has a path, for a channel with
// assets_base_url (section 13.5.14): the first 16 digits of the SHA-256 of the base URL.
static void assign_logos_keys(std::map<std::string, Selected> &selected,
                              const std::string &base_url) {
    std::string logos_key = sha256_hex(base_url).substr(0, 16);
    for (std::pair<const std::string, Selected> &item : selected) {
        if (!item.second.logo_texts.empty()) {
            item.second.logos_key = logos_key;
        }
    }
}

// The digest of a selection: the SHA-256 of each entity ID, descriptor hash and logos key, in
// the byte order of the entity IDs.
static std::string selection_digest(const std::map<std::string, Selected> &selected) {
    std::string text;
    for (const std::pair<const std::string, Selected> &item : selected) {
        text += item.first + "\t" + item.second.hash.hex;
        if (item.second.logos_key.has_value()) {
            text += "\t" + item.second.logos_key.value();
        }
        text += "\n";
    }
    return sha256_hex(text);
}

// ---- The store of signed files ----
//
//     store/<descriptor hash>-<inputs key>[-<logos key>]/<validUntil>.xml
//     store/<descriptor hash>-<inputs key>[-<logos key>]/.lock

// A signed file in its place in the store.
struct StoreFile {
    std::string path;
    Time valid_until;
};

// The signed file of a place that can be used again (section 13.5.8): the latest validUntil
// that is after `renew_at` and not after `limit`. The validUntil of the name is checked
// against the validUntil in the file, so that a name cannot disagree with the content.
static std::optional<StoreFile> reusable_file(const std::string &place, Time limit, Time renew_at) {
    std::optional<StoreFile> chosen;
    for (const std::string &name : list_directory(place)) {
        if (name.size() != 16 + 4 || !name.ends_with(".xml")) {
            continue;
        }
        std::optional<Time> valid_until = parse_compact_time(name.substr(0, 16));
        if (!valid_until.has_value() || valid_until.value() <= renew_at ||
            valid_until.value() > limit) {
            continue;
        }
        if (chosen.has_value() && valid_until.value() <= chosen.value().valid_until) {
            continue;
        }
        std::string path = join(place, name);
        std::optional<std::string> in_file = xml::read_root_attribute(path, "validUntil");
        if (!in_file.has_value() || parse_time(in_file.value()) != valid_until) {
            log_event("warning", "store_file",
                      {{.name = "path", .text = path},
                       {.name = "message",
                        .text = "the validUntil of the file is not that of its name"}});
            continue;
        }
        chosen = StoreFile{.path = path, .valid_until = valid_until.value()};
    }
    return chosen;
}

// The values that a new signature needs, other than the descriptor.
struct SignContext {
    const Publisher *publisher = nullptr;
    std::string descriptors;
    std::string manifest_id;
    std::optional<xml::PublicationValues> feed_publication;
    // The assets_base_url of the channel, or nothing.
    std::optional<std::string> assets_base_url;
    Time now;
};

// The result of the signature of one descriptor.
struct SignedFile {
    StoreFile file;
    std::optional<xml::PublicationValues> removed_publication;
    bool signed_now = false;
    // The JSON file of the entity in the place (entity_file).
    std::string facts_path;
};

// The name of the JSON file of an entity in its place of the store. The number is the
// version of the file: a new version has a new name, so that a file of an earlier version
// is not used again, and the clean-up of the store removes it.
static std::string entity_file_name() {
    return "entity-" + std::to_string(json::ENTITY_FILE_VERSION) + ".json";
}

// The JSON file of the entity of a place (SPECIFICATION.md, section 13.5.9). It makes the
// file from the signed file `store_file` of the place if the place has none: the facts do not
// depend on the signature or on validUntil. Call it under the lock of the place. Throws a
// Refusal if the signed file is not the descriptor of the selected entity: the caller skips
// the descriptor.
static std::string entity_file(const Selected &selected, const std::string &place,
                               const StoreFile &store_file) {
    std::string path = join(place, entity_file_name());
    if (path_exists(path)) {
        return path;
    }
    std::optional<std::string> bytes = read_limited(store_file.path, MAX_METADATA_BYTES);
    if (!bytes.has_value()) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::DESCRIPTOR_TOO_LARGE,
            .message = "the signed descriptor is larger than 1 MiB",
        };
    }
    xml::Doc document = xml::parse(bytes.value(), MAX_METADATA_BYTES, Limits{});
    EntityFacts facts = entity_facts(xml::root_of(document.get()), selected.entity_id);
    write_file_atomically(place, entity_file_name(), json::encode_entity_file(facts));
    return path;
}

// The new URL of a logo with the assets base URL, or nothing if the logo has no path.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static std::optional<std::string> logo_url(const std::string &base_url, const std::string &text) {
    std::optional<std::string> path_text = logo_path_text(text);
    if (!path_text.has_value()) {
        return std::nullopt;
    }
    return base_url + logo_path(path_text.value());
}

// The signed file of a selected descriptor: one that can be used again, or a new one. The
// lock of its place makes one process sign it while the others wait and then use it. A file
// of the place that cannot be used again is replaced by the new signed file, even when it
// has the name of the new one: a signature that is made is always the file that is used.
// Throws a Refusal if the new signed file is refused: the caller skips the descriptor.
static SignedFile signed_file(const Selected &selected, const std::string &store,
                              const SignContext &context, Time renew_at) {
    const Publisher &publisher = *context.publisher;
    std::string place_name = selected.hash.hex + "-" + publisher.inputs_key;
    if (selected.logos_key.has_value()) {
        place_name += "-" + selected.logos_key.value();
    }
    std::string place = join(store, place_name);
    make_directory(place);
    FileDescriptor lock = lock_exclusive(join(place, ".lock"));
    std::optional<StoreFile> existing = reusable_file(place, selected.valid_until, renew_at);
    if (existing.has_value()) {
        return {
            .file = existing.value(),
            .facts_path = entity_file(selected, place, existing.value()),
        };
    }

    std::optional<std::string> bytes =
        read_limited(join(context.descriptors, selected.hash.hex + ".xml"), MAX_METADATA_BYTES);
    if (!bytes.has_value()) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::DESCRIPTOR_TOO_LARGE,
            .message = "the descriptor is larger than 1 MiB",
        };
    }
    // The name of a descriptor file is the SHA-256 of its bytes: a file that changed after
    // stage A is not signed.
    if (sha256_hex(bytes.value()) != selected.hash.hex) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::DESCRIPTOR_HASH,
            .message = "the bytes of the descriptor are not those of its name",
        };
    }
    xml::Doc document = xml::parse(bytes.value(), MAX_METADATA_BYTES, Limits{});
    xml::prepare_descriptor(document.get(), time_text(selected.valid_until));
    // Change 7 (section 13.5.14): each logo with a path gets the URL assets_base_url +
    // path.
    if (selected.logos_key.has_value() && context.assets_base_url.has_value()) {
        const std::string &base_url = context.assets_base_url.value();
        xml::replace_logos(document.get(), [&base_url](const std::string &text) {
            return logo_url(base_url, text);
        });
    }
    SignedFile result = {.signed_now = true};
    if (publisher.inputs.mdrpi_publisher.has_value()) {
        xml::PublicationValues ours = {
            .publisher = publisher.inputs.mdrpi_publisher.value(),
            .creation_instant = time_text(context.now),
            .publication_id = context.manifest_id,
        };
        result.removed_publication =
            xml::add_publication(document.get(), ours, context.feed_publication);
    }
    xmlNode *signature =
        signature_template(document.get(), {.method = publisher.method, .uri = ""});
    xml::put_root_signature(document.get(), signature);
    sign_template(signature, publisher.key, publisher.certificate);
    std::string signed_bytes = serialize(document.get());
    check_metadata_document(signed_bytes, selected.entity_id, {publisher.certificate}, Limits{});
    std::string name = compact_time(selected.valid_until) + ".xml";
    write_file_atomically(place, name, signed_bytes);
    result.file = {.path = join(place, name), .valid_until = selected.valid_until};
    result.facts_path = entity_file(selected, place, result.file);
    return result;
}

// ---- A channel ----

// The result of the work of one channel.
enum class ChannelOutcome : uint8_t { CURRENT, PUBLISHED, FAILED, LOCKED };

static const char *outcome_text(ChannelOutcome outcome) {
    switch (outcome) {
    case ChannelOutcome::CURRENT:
        return "current";
    case ChannelOutcome::PUBLISHED:
        return "published";
    case ChannelOutcome::FAILED:
        return "failed";
    case ChannelOutcome::LOCKED:
        return "locked";
    }
    return "failed";
}

// The current manifest of a channel, or nothing.
static std::optional<Manifest> current_manifest(const std::string &channel_directory) {
    std::string manifest_path = join(join(channel_directory, "current"), "manifest.json");
    std::optional<std::string> text = read_limited(manifest_path, MAX_SMALL_FILE_BYTES);
    if (!text.has_value()) {
        return std::nullopt;
    }
    try {
        return json::decode_manifest(text.value(), manifest_path);
    } catch (const Refusal &refusal) {
        log_event("warning", "manifest_json",
                  {{.name = "path", .text = channel_directory},
                   {.name = "message", .text = refusal.message}});
        return std::nullopt;
    }
}

// The base URL of `logos` of a manifest.
static std::string logos_base_url(const ManifestLogos &logos) {
    return logos.base_url;
}

// True if `logos` of a manifest has the base URL `base_url`, or if both are nothing. The
// count is not compared: it follows from the entities.
static bool same_logos(const std::optional<ManifestLogos> &logos,
                       const std::optional<std::string> &base_url) {
    return logos.transform(logos_base_url) == base_url;
}

// The input of the current-manifest check of one channel.
struct ChannelCurrentInput {
    const Channel &channel;
    const Manifest &manifest;
    const std::vector<SourceBody> &bodies;
    const PublishRequest &request;
    const Publisher &publisher;
    Time now;
};

// True if the channel needs no work in this run (section 13.5.9): each source uses the body
// of the current manifest, no limit of a body comes before the renewal time, the manifest
// has enough validity, and the signing inputs and the base URL of the logos are the same.
static bool channel_is_current(const ChannelCurrentInput &input) {
    const Channel &channel = input.channel;
    const Manifest &manifest = input.manifest;
    const std::vector<SourceBody> &bodies = input.bodies;
    const PublishRequest &request = input.request;
    const Publisher &publisher = input.publisher;
    const Time now = input.now;
    Time renew_at = now + request.settings.republish_before;
    if (manifest.valid_until <= renew_at || !(manifest.signing_inputs == publisher.inputs) ||
        manifest.sources.size() != channel.sources.size() ||
        !same_logos(manifest.logos, channel.assets_base_url)) {
        return false;
    }
    for (size_t index = 0; index < channel.sources.size(); index++) {
        const ManifestSource &used = manifest.sources[index];
        const SourceBody &body = bodies[index];
        const FeedSource &source = source_of(request, channel.sources[index].url);
        if (used.url != channel.sources[index].url || !(used.body == body.body.hash)) {
            return false;
        }
        if (body.body.confirmed_at + source.max_stale <= renew_at) {
            return false;
        }
        if (body.verified.feed_valid_until.has_value() &&
            body.verified.feed_valid_until.value() <= renew_at) {
            return false;
        }
    }
    return true;
}

// True if the entities directory of the current manifest of the channel has as many JSON
// files as XML files (section 13.5.9). A manifest with fewer JSON files is not current.
static bool has_entity_files(const std::string &channel_directory) {
    size_t xml_files = 0;
    size_t json_files = 0;
    std::string entities = join(join(channel_directory, "current"), "entities");
    for (const std::string &name : list_directory(entities)) {
        if (name.ends_with(".xml")) {
            xml_files = xml_files + 1;
        } else if (name.ends_with(".json")) {
            json_files = json_files + 1;
        }
    }
    return xml_files == json_files;
}

// The files of one manifest that write_manifest writes.
struct ManifestWrite {
    const std::string &channel_directory;
    const Manifest &manifest;
    const std::vector<ManifestEntity> &entities;
    const std::map<std::string, std::string> &files;
    const std::vector<LogoLine> &logos;
};

// Writes the manifest directory and makes it current (section 13.5.9).
static void write_manifest(const ManifestWrite &input) {
    const std::string &channel_directory = input.channel_directory;
    const Manifest &manifest = input.manifest;
    const std::vector<ManifestEntity> &entities = input.entities;
    const std::map<std::string, std::string> &files = input.files;
    const std::vector<LogoLine> &logos = input.logos;
    std::string manifests = join(channel_directory, "manifests");
    make_directory(manifests);
    std::string temporary = join(manifests, "." + manifest.manifest_id + ".tmp");
    remove_tree(temporary);
    make_directory(temporary);
    std::string entity_directory = join(temporary, "entities");
    make_directory(entity_directory);
    for (const std::pair<const std::string, std::string> &item : files) {
        std::string target = join(entity_directory, item.first);
        if (link(item.second.c_str(), target.c_str()) != 0) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::IO,
                .message = "cannot link the file " + target,
            };
        }
    }
    write_new_file(join(temporary, "entities.jsonl"), json::encode_manifest_entities(entities));
    write_new_file(join(temporary, "logos.jsonl"), json::encode_logo_lines(logos));
    write_new_file(join(temporary, "manifest.json"), json::encode_manifest(manifest));
    sync_directory(entity_directory);
    sync_directory(temporary);
    rename_path(temporary, join(manifests, manifest.manifest_id));
    sync_directory(manifests);

    std::string link_temporary = join(channel_directory, ".current.tmp");
    unlink(link_temporary.c_str());
    std::string target = "manifests/" + manifest.manifest_id;
    if (symlink(target.c_str(), link_temporary.c_str()) != 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::IO,
            .message = "cannot make the link " + link_temporary,
        };
    }
    rename_path(link_temporary, join(channel_directory, "current"));
    sync_directory(channel_directory);
}

// Removes the manifests of a channel other than the last `keep` and the current one, and the
// temporary directories of a run that stopped.
static void clean_manifests(const std::string &channel_directory, int64_t keep,
                            const std::string &current_id) {
    std::string manifests = join(channel_directory, "manifests");
    std::vector<std::string> kept;
    for (const std::string &name : list_directory(manifests)) {
        if (name.starts_with(".")) {
            remove_tree(join(manifests, name));
        } else {
            kept.push_back(name);
        }
    }
    size_t keep_count = static_cast<size_t>(keep);
    if (kept.size() <= keep_count) {
        return;
    }
    for (size_t i = 0; i < kept.size() - keep_count; i++) {
        if (kept[i] != current_id) {
            remove_tree(join(manifests, kept[i]));
        }
    }
}

// The values of a run, for each channel.
struct Run {
    const PublishRequest *request = nullptr;
    const Publisher *publisher = nullptr;
    std::string downloads;
    std::string verified;
    std::string out;
    std::string store;
    Time now;
};

// The removed mdrpi:PublicationInfo of each entity of the current manifest, by entity ID and
// descriptor hash, for a signed file that is used again. Only with mdrpi.
static std::map<std::string, std::optional<xml::PublicationValues>>
previous_removed(const std::string &channel_directory) {
    std::map<std::string, std::optional<xml::PublicationValues>> removed;
    std::string entities_path = join(join(channel_directory, "current"), "entities.jsonl");
    std::optional<std::string> text = read_limited(entities_path, MAX_ENTITIES_BYTES);
    if (!text.has_value()) {
        return removed;
    }
    try {
        for (const ManifestEntity &entity :
             json::decode_manifest_entities(text.value(), entities_path)) {
            removed[entity.entity_id + "\t" + entity.descriptor.hex] = entity.removed_publication;
        }
    } catch (const Refusal &refusal) {
        log_event("warning", "entities_jsonl", {{.name = "message", .text = refusal.message}});
    }
    return removed;
}

static ChannelOutcome publish_channel(const Channel &channel, const Run &run) {
    const PublishRequest &request = *run.request;
    const Publisher &publisher = *run.publisher;
    std::string channel_directory = join(run.out, channel.name);
    make_directory(channel_directory);
    std::optional<FileDescriptor> lock = try_lock_exclusive(join(channel_directory, ".lock"));
    if (!lock.has_value()) {
        log_event("warning", "channel_locked", {{.name = "channel", .text = channel.name}});
        return ChannelOutcome::LOCKED;
    }

    // The body of each source: the newest that stage A verified and that is in its limits.
    std::vector<SourceBody> bodies;
    for (const ChannelSource &channel_source : channel.sources) {
        const FeedSource &source = source_of(request, channel_source.url);
        std::optional<SourceBody> body =
            usable_body(source, list_bodies(run.downloads, source), run.verified, run.now);
        if (!body.has_value()) {
            log_event(
                "error", "channel_not_published",
                {{.name = "channel", .text = channel.name},
                 {.name = "url", .text = channel_source.url},
                 {.name = "message", .text = "the source has no verified body in its limits"}});
            return ChannelOutcome::FAILED;
        }
        if (!body.value().newest) {
            log_event(
                "warning", "older_body",
                {{.name = "channel", .text = channel.name},
                 {.name = "url", .text = channel_source.url},
                 {.name = "body", .text = body.value().body.hash.hex},
                 {.name = "confirmed_at", .text = time_text(body.value().body.confirmed_at)}});
        }
        bodies.push_back(body.value());
    }

    std::optional<Manifest> current = current_manifest(channel_directory);
    bool current_has_entity_files = current.has_value() && has_entity_files(channel_directory);
    if (current_has_entity_files && channel_is_current({
                                        .channel = channel,
                                        .manifest = current.value(),
                                        .bodies = bodies,
                                        .request = request,
                                        .publisher = publisher,
                                        .now = run.now,
                                    })) {
        return ChannelOutcome::CURRENT;
    }

    std::vector<std::vector<VerifiedEntity>> entities;
    for (const SourceBody &body : bodies) {
        std::string entities_path = join(join(run.verified, body.body.hash.hex), "entities.jsonl");
        std::optional<std::string> text = read_limited(entities_path, MAX_ENTITIES_BYTES);
        if (!text.has_value()) {
            log_event("error", "channel_not_published",
                      {{.name = "channel", .text = channel.name},
                       {.name = "body", .text = body.body.hash.hex},
                       {.name = "message", .text = "entities.jsonl cannot be read"}});
            return ChannelOutcome::FAILED;
        }
        // verified.json names the bytes of entities.jsonl, and the name of each descriptor
        // file is the hash of its bytes (signed_file): a file that changed after stage A is
        // not used.
        if (sha256_hex(text.value()) != body.verified.entities_sha256) {
            log_event(
                "error", "channel_not_published",
                {{.name = "channel", .text = channel.name},
                 {.name = "body", .text = body.body.hash.hex},
                 {.name = "message", .text = "entities.jsonl is not the file that stage A wrote"}});
            return ChannelOutcome::FAILED;
        }
        entities.push_back(json::decode_verified_entities(text.value(), entities_path));
    }

    std::map<std::string, int64_t> skipped;
    std::map<std::string, Selected> selected = select_descriptors(
        {
            .channel = channel,
            .bodies = bodies,
            .entities = entities,
            .request = request,
            .publisher = publisher,
            .now = run.now,
        },
        skipped);
    if (channel.assets_base_url.has_value()) {
        assign_logos_keys(selected, channel.assets_base_url.value());
    }
    std::string digest = selection_digest(selected);
    Time renew_at = run.now + request.settings.republish_before;

    // The manifest ID: the time, the digest and the signing inputs. A run in the same second
    // with the same selection and the same key (a renewal of validity) adds a number, so that
    // the ID of a new manifest is never that of an existing one.
    std::string manifest_id = compact_time(run.now) + "-" + digest.substr(0, 12) + "-" +
                              publisher.inputs_key.substr(0, 8);
    std::string manifests_directory = join(channel_directory, "manifests");
    for (int64_t number = 2; path_exists(join(manifests_directory, manifest_id)); number++) {
        manifest_id = compact_time(run.now) + "-" + digest.substr(0, 12) + "-" +
                      publisher.inputs_key.substr(0, 8) + "-" + std::to_string(number);
    }
    Manifest manifest = {
        .channel = channel.name,
        .manifest_id = manifest_id,
        .published_at = run.now,
        .digest = digest,
        .valid_until = run.now + request.settings.valid_for,
        .signing_inputs = publisher.inputs,
    };
    for (const SourceBody &body : bodies) {
        manifest.sources.push_back({
            .url = body.verified.url,
            .body = body.body.hash,
            .confirmed_at = body.body.confirmed_at,
            .newest = body.newest,
            .feed_valid_until = body.verified.feed_valid_until,
            .publication = body.verified.publication,
        });
    }
    std::map<std::string, std::optional<xml::PublicationValues>> removed;
    if (publisher.inputs.mdrpi_publisher.has_value()) {
        removed = previous_removed(channel_directory);
    }

    std::vector<ManifestEntity> lines;
    std::map<std::string, std::string> files;
    // The lines of logos.jsonl: the same text has the same path, so each path is one time.
    std::set<LogoLine> logo_lines;
    int64_t signatures = 0;
    for (const std::pair<const std::string, Selected> &item : selected) {
        const Selected &chosen = item.second;
        const SourceBody &body = bodies[chosen.source];
        SignContext context = {
            .publisher = &publisher,
            .descriptors = join(join(run.verified, body.body.hash.hex), "descriptors"),
            .manifest_id = manifest.manifest_id,
            .feed_publication = body.verified.publication,
            .assets_base_url = channel.assets_base_url,
            .now = run.now,
        };
        SignedFile file;
        try {
            file = signed_file(chosen, run.store, context, renew_at);
        } catch (const Refusal &refusal) {
            if (refusal.reason == ErrorReason::INTERNAL_ERROR &&
                refusal_detail_is(refusal.detail, ErrorDetail::IO)) {
                throw;
            }
            skipped["rpc_check"] = skipped["rpc_check"] + 1;
            log_event("warning", "descriptor_skipped",
                      {{.name = "channel", .text = channel.name},
                       {.name = "entity", .text = chosen.entity_id},
                       {.name = "detail", .text = std::string(refusal_detail_text(refusal.detail))},
                       {.name = "message", .text = refusal.message}});
            continue;
        }
        ManifestEntity line = {
            .entity_id = chosen.entity_id,
            .source = chosen.source,
            .descriptor = chosen.hash,
            .valid_until = file.file.valid_until,
            .removed_publication = file.removed_publication,
            .logos_key = chosen.logos_key,
        };
        if (file.signed_now) {
            signatures = signatures + 1;
        } else {
            std::map<std::string, std::optional<xml::PublicationValues>>::iterator found =
                removed.find(chosen.entity_id + "\t" + chosen.hash.hex);
            if (found != removed.end()) {
                line.removed_publication = found->second;
            }
        }
        manifest.valid_until = std::min(manifest.valid_until, line.valid_until);
        files[sha1_hex(chosen.entity_id) + ".xml"] = file.file.path;
        files[sha1_hex(chosen.entity_id) + ".json"] = file.facts_path;
        lines.push_back(line);
        if (chosen.logos_key.has_value()) {
            for (const std::string &text : chosen.logo_texts) {
                logo_lines.insert({.path = logo_path(text), .text = text});
            }
        }
    }
    manifest.entities = static_cast<int64_t>(lines.size());
    manifest.skipped = skipped;
    if (channel.assets_base_url.has_value()) {
        manifest.logos = ManifestLogos{.base_url = channel.assets_base_url.value(),
                                       .count = static_cast<int64_t>(logo_lines.size())};
    }

    if (current_has_entity_files && current.value().digest == digest && signatures == 0 &&
        current.value().signing_inputs == publisher.inputs &&
        current.value().valid_until == manifest.valid_until &&
        same_logos(current.value().logos, channel.assets_base_url)) {
        return ChannelOutcome::CURRENT;
    }
    write_manifest({
        .channel_directory = channel_directory,
        .manifest = manifest,
        .entities = lines,
        .files = files,
        .logos = std::vector<LogoLine>(logo_lines.begin(), logo_lines.end()),
    });
    clean_manifests(channel_directory, request.settings.keep_manifests, manifest.manifest_id);
    log_event("info", "channel_published",
              {{.name = "channel", .text = channel.name},
               {.name = "manifest", .text = manifest.manifest_id},
               {.name = "entities", .number = manifest.entities},
               {.name = "signatures", .number = signatures},
               {.name = "valid_until", .text = time_text(manifest.valid_until)}});
    return ChannelOutcome::PUBLISHED;
}

// Removes the places of the store that no manifest uses: each file with a link count of 1, and
// then the places with no signed file. Only under the exclusive lock of the store, when no
// other process of `saml-glovebox publish` runs.
static void clean_store(const std::string &store) {
    for (const std::string &place_name : list_directory(store)) {
        if (place_name.starts_with(".")) {
            continue;
        }
        std::string place = join(store, place_name);
        bool kept = false;
        for (const std::string &name : list_directory(place)) {
            if (name == ".lock") {
                continue;
            }
            std::string path = join(place, name);
            struct stat status = {};
            if (lstat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode) &&
                status.st_nlink == 1) {
                unlink(path.c_str());
            } else {
                kept = true;
            }
        }
        if (!kept) {
            remove_tree(place);
        }
    }
}

ExitStatus run_publish(const Publish &command) {
    PublishRequest request = load_request(command.request);
    Publisher publisher = load_publisher(command, request.settings);
    Run run = {
        .request = &request,
        .publisher = &publisher,
        .downloads = command.downloads,
        .verified = command.verified,
        .out = command.out,
        .now = command.now,
    };
    run.store = join(run.out, "store");
    for (const std::string &directory : {run.downloads, run.verified, run.out}) {
        if (!is_directory(directory)) {
            throw StartError{"not a directory: " + directory};
        }
    }
    const std::vector<std::string> &names = command.channels;
    std::vector<const Channel *> channels;
    for (const Channel &channel : request.channels) {
        if (names.empty() || std::find(names.begin(), names.end(), channel.name) != names.end()) {
            channels.push_back(&channel);
        }
    }
    for (const std::string &name : names) {
        bool known = false;
        for (const Channel &channel : request.channels) {
            known = known || channel.name == name;
        }
        if (!known) {
            throw StartError{"--channel names a channel that is not in the request: " + name};
        }
    }
    make_directory(run.store);
    log_event("info", "publish_start",
              {{.name = "version", .text = saml_glovebox_version()},
               {.name = "channels", .number = static_cast<int64_t>(channels.size())}});

    std::map<std::string, ChannelOutcome> outcomes;
    {
        // Each process of `saml-glovebox publish` holds the shared lock of the store while it
        // works, so that no process removes a signed file that a different one is about to link.
        FileDescriptor store_lock = lock_shared(join(run.out, ".store.lock"));
        for (const Channel *channel : channels) {
            outcomes[channel->name] = publish_channel(*channel, run);
        }
    }
    std::optional<FileDescriptor> cleaner = try_lock_exclusive(join(run.out, ".store.lock"));
    if (cleaner.has_value()) {
        clean_store(run.store);
    }

    bool failed = false;
    bool locked = false;
    std::vector<LogField> fields = {{.name = "peak_kib", .number = peak_memory_kib()}};
    for (const std::pair<const std::string, ChannelOutcome> &item : outcomes) {
        fields.push_back({.name = "channel." + item.first, .text = outcome_text(item.second)});
        switch (item.second) {
        case ChannelOutcome::FAILED:
            failed = true;
            break;
        case ChannelOutcome::LOCKED:
            locked = true;
            break;
        case ChannelOutcome::CURRENT:
        case ChannelOutcome::PUBLISHED:
            break;
        }
    }
    log_event("info", "publish_end", fields);
    if (failed) {
        return ExitStatus::PARTIAL;
    }
    if (locked) {
        return ExitStatus::LOCKED;
    }
    return ExitStatus::OK;
}
