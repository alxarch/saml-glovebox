// The files that `saml-glovebox feed verify` and `saml-glovebox publish` write and read
// again (publish.hpp): verified.json, refused.json and entities.jsonl of a verified
// directory, and manifest.json, entities.jsonl and logos.jsonl of a manifest.
//
// Each object has one write function and one read function. The members are written in
// the order of the write function. These files have null for "no value", so such a member
// is always there. A line of a JSON Lines file is an array of fixed items. The request and
// the files of the host are in publish_request.cpp.
#include "publish.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "../publish_common.hpp"
#include "file_values.hpp"

namespace json {

static const size_t MAX_NAME_BYTES = 1024;

// The version of verified.json. Version 3 has the logo texts with a path in entities.jsonl
// (section 13.5.14); stage A reads a body of an earlier version again.
static const int64_t VERIFIED_VERSION = 3;

// ---- The parts of the files ----

// An mdrpi:PublicationInfo, or null. `creation_instant` and `publication_id` are not
// written when they have no value.
static yyjson_mut_val *publication_value(yyjson_mut_doc *doc,
                                         const std::optional<xml::PublicationValues> &values) {
    if (!values.has_value()) {
        return yyjson_mut_null(doc);
    }
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "publisher", values.value().publisher);
    put_optional_text(doc, object, "creation_instant", values.value().creation_instant);
    put_optional_text(doc, object, "publication_id", values.value().publication_id);
    return object;
}

static std::optional<xml::PublicationValues> read_publication(yyjson_val *value) {
    if (yyjson_is_null(value)) {
        return std::nullopt;
    }
    xml::PublicationValues result;
    read_file_members(
        value, {
                   {"publisher",
                    [&result](yyjson_val *item) { result.publisher = file_text_value(item); }},
                   {.name = "creation_instant",
                    .read =
                        [&result](yyjson_val *item) {
                            result.creation_instant = file_bounded_text(item, MAX_NAME_BYTES);
                        },
                    .required = false},
                   {.name = "publication_id",
                    .read =
                        [&result](yyjson_val *item) {
                            result.publication_id = file_bounded_text(item, MAX_NAME_BYTES);
                        },
                    .required = false},
               });
    return result;
}

// A time in UTC, or nothing for null.
static std::optional<Time> read_optional_time(yyjson_val *value) {
    if (yyjson_is_null(value)) {
        return std::nullopt;
    }
    return file_time(value);
}

// A text, or nothing for null.
static std::optional<std::string> read_optional_text(yyjson_val *value) {
    if (yyjson_is_null(value)) {
        return std::nullopt;
    }
    return file_text_value(value);
}

static yyjson_mut_val *trust_record_value(yyjson_mut_doc *doc, const TrustRecord &trust) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "mode", trust_mode_text(trust.mode));
    put_texts(doc, object, "certificate_sha256", trust.certificate_sha256);
    put_bool(doc, object, "require_valid_until", trust.require_valid_until);
    put_integer(doc, object, "max_validity_seconds", trust.max_validity_seconds);
    return object;
}

// The word of `trust.mode`.
static TrustMode read_trust_mode(yyjson_val *value) {
    std::optional<std::string> text = text_of(value);
    if (!text.has_value()) {
        throw FileProblem{"wrong_type: the value must be text"};
    }
    std::optional<TrustMode> mode = trust_mode_from_text(text.value());
    if (!mode.has_value()) {
        throw FileProblem{"out_of_range: the word is not a trust mode"};
    }
    return mode.value();
}

static TrustRecord read_trust_record(yyjson_val *value) {
    TrustRecord trust;
    read_file_members(
        value, {
                   {"mode", [&trust](yyjson_val *item) { trust.mode = read_trust_mode(item); }},
                   {"certificate_sha256",
                    [&trust](yyjson_val *item) {
                        trust.certificate_sha256 = file_bounded_texts(item, 64);
                    }},
                   {"require_valid_until",
                    [&trust](yyjson_val *item) { trust.require_valid_until = file_flag(item); }},
                   {"max_validity_seconds",
                    [&trust](yyjson_val *item) {
                        trust.max_validity_seconds = file_number(item, 0, MAX_FILE_NUMBER);
                    }},
               });
    return trust;
}

// `skipped`: an object with a count for each name, in the byte order of the names.
static yyjson_mut_val *skipped_value(yyjson_mut_doc *doc,
                                     const std::map<std::string, int64_t> &skipped) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    for (const auto &[name, count] : skipped) {
        // yyjson does not copy the name of a member: the document gets a copy.
        yyjson_mut_obj_add(object, text_value(doc, name), yyjson_mut_sint(doc, count));
    }
    return object;
}

// `skipped`. Each member is read, and a name that is there two times keeps its first
// count. One count that is not correct is the problem of its member. More than one is one
// problem of the object: its text names no member.
static std::map<std::string, int64_t> read_skipped(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw FileProblem{"Could not cast to object!"};
    }
    std::map<std::string, int64_t> skipped;
    std::vector<std::string> problems;
    for (const std::pair<std::string, yyjson_val *> &member : members_of(value)) {
        try {
            int64_t count = file_number(member.second, 0, MAX_FILE_NUMBER);
            skipped.emplace(member.first, count);
        } catch (const FileProblem &problem) {
            problems.push_back("Failed to parse field '" + member.first + "': " + problem.text);
        }
    }
    if (problems.size() == 1) {
        throw FileProblem{problems[0]};
    }
    if (problems.size() > 1) {
        throw FileProblem{"Found " + std::to_string(problems.size()) + " errors"};
    }
    return skipped;
}

// ---- verified.json, refused.json ----

std::string encode_verified(const VerifiedBody &verified) {
    MutDoc document = new_document();
    yyjson_mut_doc *doc = document.get();
    yyjson_mut_val *file = yyjson_mut_obj(doc);
    put_integer(doc, file, "version", VERIFIED_VERSION);
    put_text(doc, file, "url", verified.url);
    put_text(doc, file, "body_sha256", verified.body.hex);
    put_text(doc, file, "verified_at", time_text(verified.verified_at));
    put_value(doc, file, "trust", trust_record_value(doc, verified.trust));
    put_value(doc, file, "feed_valid_until", optional_time_value(doc, verified.feed_valid_until));
    put_value(doc, file, "publication", publication_value(doc, verified.publication));
    put_value(doc, file, "skipped", skipped_value(doc, verified.skipped));
    put_integer(doc, file, "entities", static_cast<int64_t>(verified.entities.size()));
    put_text(doc, file, "entities_sha256", verified.entities_sha256);
    return file_text(doc, file, YYJSON_WRITE_PRETTY_TWO_SPACES) + "\n";
}

static VerifiedBody read_verified(yyjson_val *value) {
    VerifiedBody verified;
    read_file_members(
        value,
        {
            {"version",
             [](yyjson_val *item) { file_number(item, VERIFIED_VERSION, VERIFIED_VERSION); }},
            {"url", [&verified](yyjson_val *item) { verified.url = file_text_value(item); }},
            {"body_sha256",
             [&verified](yyjson_val *item) { verified.body.hex = file_sha256(item); }},
            {"verified_at",
             [&verified](yyjson_val *item) { verified.verified_at = file_time(item); }},
            {"trust", [&verified](yyjson_val *item) { verified.trust = read_trust_record(item); }},
            {"feed_valid_until",
             [&verified](yyjson_val *item) {
                 verified.feed_valid_until = read_optional_time(item);
             }},
            {"publication",
             [&verified](yyjson_val *item) { verified.publication = read_publication(item); }},
            {"skipped", [&verified](yyjson_val *item) { verified.skipped = read_skipped(item); }},
            {"entities", [](yyjson_val *item) { file_number(item, 0, MAX_FILE_NUMBER); }},
            {"entities_sha256",
             [&verified](yyjson_val *item) { verified.entities_sha256 = file_sha256(item); }},
        });
    return verified;
}

VerifiedBody decode_verified(const std::string &text, const std::string &path) {
    Doc document = file_document(text, path);
    try {
        return read_verified(yyjson_doc_get_root(document.get()));
    } catch (const FileProblem &problem) {
        throw file_refusal(path, problem.text);
    }
}

std::string encode_refused(const RefusedBody &refused) {
    MutDoc document = new_document();
    yyjson_mut_doc *doc = document.get();
    yyjson_mut_val *file = yyjson_mut_obj(doc);
    put_integer(doc, file, "version", 1);
    put_text(doc, file, "url", refused.url);
    put_text(doc, file, "body_sha256", refused.body.hex);
    put_text(doc, file, "refused_at", time_text(refused.refused_at));
    put_value(doc, file, "trust", trust_record_value(doc, refused.trust));
    put_text(doc, file, "reason", refused.reason);
    put_text(doc, file, "detail", refused.detail);
    put_text(doc, file, "message", refused.message);
    return file_text(doc, file, YYJSON_WRITE_PRETTY_TWO_SPACES) + "\n";
}

static RefusedBody read_refused(yyjson_val *value) {
    RefusedBody refused;
    read_file_members(
        value,
        {
            {"version", [](yyjson_val *item) { file_number(item, 1, 1); }},
            {"url", [&refused](yyjson_val *item) { refused.url = file_text_value(item); }},
            {"body_sha256", [&refused](yyjson_val *item) { refused.body.hex = file_sha256(item); }},
            {"refused_at", [&refused](yyjson_val *item) { refused.refused_at = file_time(item); }},
            {"trust", [&refused](yyjson_val *item) { refused.trust = read_trust_record(item); }},
            {"reason", [&refused](yyjson_val *item) { refused.reason = file_text_value(item); }},
            {"detail", [&refused](yyjson_val *item) { refused.detail = file_text_value(item); }},
            {"message", [&refused](yyjson_val *item) { refused.message = file_text_value(item); }},
        });
    return refused;
}

RefusedBody decode_refused(const std::string &text, const std::string &path) {
    Doc document = file_document(text, path);
    try {
        return read_refused(yyjson_doc_get_root(document.get()));
    } catch (const FileProblem &problem) {
        throw file_refusal(path, problem.text);
    }
}

// ---- JSON Lines ----

// The lines of JSON Lines text: one array for each line that is not empty.
static std::vector<std::string> lines_of(const std::string &text) {
    std::vector<std::string> lines;
    size_t start = 0;
    while (start < text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) {
            end = text.size();
        }
        if (end > start) {
            lines.push_back(text.substr(start, end - start));
        }
        start = end + 1;
    }
    return lines;
}

// A line of entities.jsonl of a verified directory: the entity ID, the hash of the
// descriptor, the earliest validUntil and the logo texts.
std::string encode_verified_entities(const std::vector<VerifiedEntity> &entities) {
    std::string text;
    for (const VerifiedEntity &entity : entities) {
        MutDoc document = new_document();
        yyjson_mut_doc *doc = document.get();
        yyjson_mut_val *line = yyjson_mut_arr(doc);
        yyjson_mut_arr_append(line, text_value(doc, entity.entity_id));
        yyjson_mut_arr_append(line, text_value(doc, entity.hash.hex));
        yyjson_mut_arr_append(line, optional_time_value(doc, entity.valid_limit));
        yyjson_mut_arr_append(line, texts_value(doc, entity.logos));
        text += file_text(doc, line, YYJSON_WRITE_NOFLAG) + "\n";
    }
    return text;
}

static VerifiedEntity read_verified_entity(yyjson_val *value) {
    VerifiedEntity entity;
    read_file_line(
        value, {
                   [&entity](yyjson_val *item) { entity.entity_id = file_text_value(item); },
                   [&entity](yyjson_val *item) { entity.hash.hex = file_sha256(item); },
                   [&entity](yyjson_val *item) { entity.valid_limit = read_optional_time(item); },
                   [&entity](yyjson_val *item) { entity.logos = file_texts(item); },
               });
    return entity;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
std::vector<VerifiedEntity> decode_verified_entities(const std::string &text,
                                                     const std::string &path) {
    std::vector<VerifiedEntity> entities;
    for (const std::string &line : lines_of(text)) {
        Doc document = file_document(line, path);
        try {
            entities.push_back(read_verified_entity(yyjson_doc_get_root(document.get())));
        } catch (const FileProblem &problem) {
            throw file_refusal(path, problem.text);
        }
    }
    return entities;
}

// ---- manifest.json ----

static yyjson_mut_val *signing_inputs_value(yyjson_mut_doc *doc, const SigningInputs &inputs) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "certificate_sha256", inputs.certificate_sha256);
    put_value(doc, object, "mdrpi_publisher", optional_text_value(doc, inputs.mdrpi_publisher));
    put_integer(doc, object, "rules_version", inputs.rules_version);
    return object;
}

static SigningInputs read_signing_inputs(yyjson_val *value) {
    SigningInputs inputs;
    read_file_members(
        value,
        {
            {"certificate_sha256",
             [&inputs](yyjson_val *item) { inputs.certificate_sha256 = file_text_value(item); }},
            {"mdrpi_publisher",
             [&inputs](yyjson_val *item) { inputs.mdrpi_publisher = read_optional_text(item); }},
            {"rules_version",
             [&inputs](yyjson_val *item) {
                 inputs.rules_version = file_number(item, 0, MAX_FILE_NUMBER);
             }},
        });
    return inputs;
}

static yyjson_mut_val *manifest_source_value(yyjson_mut_doc *doc, const ManifestSource &source) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "url", source.url);
    put_text(doc, object, "body_sha256", source.body.hex);
    put_text(doc, object, "confirmed_at", time_text(source.confirmed_at));
    put_bool(doc, object, "newest", source.newest);
    put_value(doc, object, "feed_valid_until", optional_time_value(doc, source.feed_valid_until));
    put_value(doc, object, "publication", publication_value(doc, source.publication));
    return object;
}

static ManifestSource read_manifest_source(yyjson_val *value) {
    ManifestSource source;
    read_file_members(
        value,
        {
            {"url", [&source](yyjson_val *item) { source.url = file_text_value(item); }},
            {"body_sha256", [&source](yyjson_val *item) { source.body.hex = file_sha256(item); }},
            {"confirmed_at",
             [&source](yyjson_val *item) { source.confirmed_at = file_time(item); }},
            {"newest", [&source](yyjson_val *item) { source.newest = file_flag(item); }},
            {"feed_valid_until",
             [&source](yyjson_val *item) { source.feed_valid_until = read_optional_time(item); }},
            {"publication",
             [&source](yyjson_val *item) { source.publication = read_publication(item); }},
        });
    return source;
}

static std::vector<ManifestSource> read_manifest_sources(yyjson_val *value) {
    std::vector<ManifestSource> sources;
    for (yyjson_val *item : file_items(value)) {
        sources.push_back(read_manifest_source(item));
    }
    return sources;
}

// `logos` of a manifest, or null.
static yyjson_mut_val *manifest_logos_value(yyjson_mut_doc *doc,
                                            const std::optional<ManifestLogos> &logos) {
    if (!logos.has_value()) {
        return yyjson_mut_null(doc);
    }
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "base_url", logos.value().base_url);
    put_integer(doc, object, "count", logos.value().count);
    return object;
}

static std::optional<ManifestLogos> read_manifest_logos(yyjson_val *value) {
    if (yyjson_is_null(value)) {
        return std::nullopt;
    }
    ManifestLogos logos;
    read_file_members(
        value,
        {
            {"base_url", [&logos](yyjson_val *item) { logos.base_url = file_text_value(item); }},
            {"count",
             [&logos](yyjson_val *item) { logos.count = file_number(item, 0, MAX_FILE_NUMBER); }},
        });
    return logos;
}

std::string encode_manifest(const Manifest &manifest) {
    MutDoc document = new_document();
    yyjson_mut_doc *doc = document.get();
    yyjson_mut_val *sources = yyjson_mut_arr(doc);
    for (const ManifestSource &source : manifest.sources) {
        yyjson_mut_arr_append(sources, manifest_source_value(doc, source));
    }
    yyjson_mut_val *file = yyjson_mut_obj(doc);
    put_integer(doc, file, "version", 1);
    put_text(doc, file, "channel", manifest.channel);
    put_text(doc, file, "manifest_id", manifest.manifest_id);
    put_text(doc, file, "published_at", time_text(manifest.published_at));
    put_text(doc, file, "digest", manifest.digest);
    put_text(doc, file, "valid_until", time_text(manifest.valid_until));
    put_value(doc, file, "signing_inputs", signing_inputs_value(doc, manifest.signing_inputs));
    put_value(doc, file, "sources", sources);
    put_integer(doc, file, "entities", manifest.entities);
    put_value(doc, file, "skipped", skipped_value(doc, manifest.skipped));
    put_value(doc, file, "logos", manifest_logos_value(doc, manifest.logos));
    return file_text(doc, file, YYJSON_WRITE_PRETTY_TWO_SPACES) + "\n";
}

static Manifest read_manifest(yyjson_val *value) {
    Manifest manifest;
    read_file_members(
        value,
        {
            {"version", [](yyjson_val *item) { file_number(item, 1, 1); }},
            {"channel",
             [&manifest](yyjson_val *item) { manifest.channel = file_text_value(item); }},
            {"manifest_id",
             [&manifest](yyjson_val *item) { manifest.manifest_id = file_text_value(item); }},
            {"published_at",
             [&manifest](yyjson_val *item) { manifest.published_at = file_time(item); }},
            {"digest", [&manifest](yyjson_val *item) { manifest.digest = file_text_value(item); }},
            {"valid_until",
             [&manifest](yyjson_val *item) { manifest.valid_until = file_time(item); }},
            {"signing_inputs",
             [&manifest](yyjson_val *item) {
                 manifest.signing_inputs = read_signing_inputs(item);
             }},
            {"sources",
             [&manifest](yyjson_val *item) { manifest.sources = read_manifest_sources(item); }},
            {"entities",
             [&manifest](yyjson_val *item) {
                 manifest.entities = file_number(item, 0, MAX_FILE_NUMBER);
             }},
            {"skipped", [&manifest](yyjson_val *item) { manifest.skipped = read_skipped(item); }},
            {"logos",
             [&manifest](yyjson_val *item) { manifest.logos = read_manifest_logos(item); }},
        });
    return manifest;
}

Manifest decode_manifest(const std::string &text, const std::string &path) {
    Doc document = file_document(text, path);
    try {
        return read_manifest(yyjson_doc_get_root(document.get()));
    } catch (const FileProblem &problem) {
        throw file_refusal(path, problem.text);
    }
}

// A line of entities.jsonl of a manifest: the entity ID, the index of its source, the hash
// of the descriptor, validUntil, the removed mdrpi:PublicationInfo and the logos key.
std::string encode_manifest_entities(const std::vector<ManifestEntity> &entities) {
    std::string text;
    for (const ManifestEntity &entity : entities) {
        MutDoc document = new_document();
        yyjson_mut_doc *doc = document.get();
        yyjson_mut_val *line = yyjson_mut_arr(doc);
        yyjson_mut_arr_append(line, text_value(doc, entity.entity_id));
        yyjson_mut_arr_append(line, yyjson_mut_uint(doc, static_cast<uint64_t>(entity.source)));
        yyjson_mut_arr_append(line, text_value(doc, entity.descriptor.hex));
        yyjson_mut_arr_append(line, text_value(doc, time_text(entity.valid_until)));
        yyjson_mut_arr_append(line, publication_value(doc, entity.removed_publication));
        yyjson_mut_arr_append(line, optional_text_value(doc, entity.logos_key));
        text += file_text(doc, line, YYJSON_WRITE_NOFLAG) + "\n";
    }
    return text;
}

static ManifestEntity read_manifest_entity(yyjson_val *value) {
    ManifestEntity entity;
    read_file_line(
        value,
        {
            [&entity](yyjson_val *item) { entity.entity_id = file_text_value(item); },
            [&entity](yyjson_val *item) { entity.source = file_index(item); },
            [&entity](yyjson_val *item) { entity.descriptor.hex = file_sha256(item); },
            [&entity](yyjson_val *item) { entity.valid_until = file_time(item); },
            [&entity](yyjson_val *item) { entity.removed_publication = read_publication(item); },
            [&entity](yyjson_val *item) { entity.logos_key = read_optional_text(item); },
        });
    return entity;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
std::vector<ManifestEntity> decode_manifest_entities(const std::string &text,
                                                     const std::string &path) {
    std::vector<ManifestEntity> entities;
    for (const std::string &line : lines_of(text)) {
        Doc document = file_document(line, path);
        try {
            entities.push_back(read_manifest_entity(yyjson_doc_get_root(document.get())));
        } catch (const FileProblem &problem) {
            throw file_refusal(path, problem.text);
        }
    }
    return entities;
}

// ---- logos.jsonl ----

std::string encode_logo_lines(const std::vector<LogoLine> &lines) {
    std::string text;
    for (const LogoLine &logo : lines) {
        MutDoc document = new_document();
        yyjson_mut_doc *doc = document.get();
        yyjson_mut_val *line = yyjson_mut_arr(doc);
        yyjson_mut_arr_append(line, text_value(doc, logo.path));
        yyjson_mut_arr_append(line, text_value(doc, logo.text));
        text += file_text(doc, line, YYJSON_WRITE_NOFLAG) + "\n";
    }
    return text;
}

} // namespace json
