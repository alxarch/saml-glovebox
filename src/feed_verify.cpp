// `saml-glovebox feed verify`: stage A of the publication. SPECIFICATION.md, section 13.5.5.
//
//     saml-glovebox feed verify --request FILE --url URL --body FILE --verified DIR
//
// Verifies one body of the source `url` with xmlsec (pass 1), extracts its descriptors
// (pass 2), and writes them to DIR/<SHA-256 of the body>/ with one rename. A refused body
// gets DIR/<SHA-256 of the body>.refused.json. A body that has a verified directory or a
// refused file for the same trust settings is not read again.
#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

#include "build.hpp"
#include "files.hpp"
#include "limits.hpp"
#include "log.hpp"
#include "publish.hpp"
#include "publish_common.hpp"
#include "refusal.hpp"
#include "signature.hpp"
#include "xml/changes.hpp"
#include "xml/stream.hpp"
#include "xml/xml.hpp"
#include "json/publish.hpp"

// The limits of one body of a feed. SPECIFICATION.md, section 13.5.5.
static const xml::StreamLimits FEED_LIMITS = {
    .max_bytes = int64_t{160} * 1024 * 1024,
    .max_tags = 1300000,
    .max_equals = 1300000,
};
static const size_t MAX_JSON_BYTES = size_t{256} * 1024 * 1024;

// The SHA-256 that the name of the body file gives ("<64 digits>.xml"), or nothing. It is
// only the name under which the result is looked for; the result is named by the SHA-256
// of the bytes.
static std::optional<BodyHash> hash_of_name(const std::string &path) {
    size_t slash = path.rfind('/');
    std::string name = path;
    if (slash != std::string::npos) {
        name = path.substr(slash + 1);
    }
    if (name.size() != 64 + 4 || !name.ends_with(".xml") || !is_sha256_hex(name.substr(0, 64))) {
        return std::nullopt;
    }
    return BodyHash{.hex = name.substr(0, 64)};
}

// Pass 1: the root, the signature and the validUntil of the root. Returns the validUntil of
// the root. Throws a Refusal if the body is refused.
static std::optional<Time> verify_pass(const FeedSource &source, const std::string &path, Time now,
                                       BodyHash &hash) {
    xml::FeedDocument feed = xml::parse_feed(path, FEED_LIMITS);
    hash = {.hex = feed.sha256};
    xml::Node root = xml::root_of(feed.document.get());
    if (root.name() != xml::MD.EntitiesDescriptor && root.name() != xml::MD.EntityDescriptor) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::ROOT,
            .message = "the root of the feed is not md:EntitiesDescriptor or md:EntityDescriptor",
        };
    }
    bool require_valid_until = true;
    const SignatureTrust *pinned = signature_trust(source.trust);
    if (pinned != nullptr) {
        require_valid_until = pinned->require_valid_until;
        xml::register_ids(feed.document.get());
        std::optional<xml::Node> signature = root.find_one_child(xml::DSIG.Signature);
        if (!signature.has_value()) {
            throw Refusal{
                .reason = ErrorReason::SIGNATURE,
                .detail = ErrorDetail::MISSING,
                .message = "the root of the feed has no one signature",
            };
        }
        SigningCertificates certificates = prepare_certificates(pinned->certificates);
        SignatureResult result = verify_signature({
            .element = root,
            .signature = signature.value(),
            .position = ElementPosition::ROOT,
            .certificates = certificates,
            .limits = Limits{},
        });
        if (!is_valid_signature(result)) {
            throw Refusal{
                .reason = ErrorReason::SIGNATURE,
                .detail = ErrorDetail::INVALID,
                .message = "the signature of the feed is not valid with a pinned certificate",
            };
        }
    } else {
        require_valid_until = configured_trust(source.trust)->require_valid_until;
    }
    std::optional<std::string> text = root.attr("validUntil").transform(trim).transform(copy_text);
    std::optional<Time> valid_until;
    if (text.has_value()) {
        valid_until = parse_time(text.value());
        if (!valid_until.has_value()) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::VALID_UNTIL,
                .message = "the validUntil of the feed is not a time in UTC",
            };
        }
        if (valid_until.value() <= now) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::VALID_UNTIL,
                .message = "the feed is not valid at this time",
                .data = ConditionErrorData{.check = ConditionCheck::VALID_UNTIL},
            };
        }
        if (valid_until.value() > now + source.max_validity) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::VALID_UNTIL,
                .message = "the validity of the feed is too long",
                .data = ConditionErrorData{.check = ConditionCheck::VALID_UNTIL},
            };
        }
    } else if (require_valid_until) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::VALID_UNTIL,
            .message = "the feed has no validUntil",
        };
    }
    // The DOM of a large feed is most of the memory of the run.
    feed.document.reset();
    collect_garbage();
    return valid_until;
}

// True if the root of `document` has a SAML role descriptor: IDPSSODescriptor or SPSSODescriptor.
static bool has_sso_role(xmlDoc *document) {
    xml::Node root = xml::root_of(document);
    return root.find_child(xml::MD.IDPSSODescriptor).has_value() ||
           root.find_child(xml::MD.SPSSODescriptor).has_value();
}

// The earliest of a limit and a time.
static std::optional<Time> earliest(std::optional<Time> limit, Time time) {
    if (!limit.has_value() || time < limit.value()) {
        return time;
    }
    return limit;
}

// The texts of the logos of a descriptor that have a path, each one time, in the order of
// the document (section 13.5.14).
static std::vector<std::string> logo_path_texts(xmlDoc *document) {
    std::vector<std::string> texts;
    for (const std::string &text : xml::logo_texts(document)) {
        std::optional<std::string> path_text = logo_path_text(text);
        if (!path_text.has_value() ||
            std::find(texts.begin(), texts.end(), path_text.value()) != texts.end()) {
            continue;
        }
        texts.push_back(path_text.value());
    }
    return texts;
}

// Pass 2: each descriptor to `descriptors`. Throws a Refusal if the body is refused.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static void extract_pass(const std::string &path, const std::string &descriptors, Time now,
                         VerifiedBody &verified) {
    xml::FeedReader reader = xml::open_feed_reader(path, FEED_LIMITS);
    for (;;) {
        std::optional<xml::FeedEntity> next = xml::next_entity(reader);
        if (!next.has_value()) {
            break;
        }
        xml::FeedEntity &item = next.value();
        std::string reason;
        std::optional<Time> limit;
        for (const std::string &text : item.group_valid_until) {
            std::optional<Time> time = parse_time(text);
            if (!time.has_value()) {
                throw Refusal{
                    .reason = ErrorReason::MALFORMED,
                    .detail = ErrorDetail::VALID_UNTIL,
                    .message = "a validUntil of the feed is not a time in UTC",
                };
            }
            limit = earliest(limit, time.value());
        }
        std::optional<std::string> own = xml::root_of(item.document.get())
                                             .attr("validUntil")
                                             .transform(trim)
                                             .transform(copy_text);
        if (own.has_value()) {
            std::optional<Time> time = parse_time(own.value());
            if (time.has_value()) {
                limit = earliest(limit, time.value());
            } else {
                reason = "valid_until";
            }
        }
        if (item.entity_id.empty()) {
            reason = "no_entity_id";
        } else if (item.entity_id.size() > MAX_ENTITY_ID_BYTES) {
            reason = "entity_id_too_long";
        } else if (!has_sso_role(item.document.get())) {
            reason = "no_role";
        } else if (item.prefix_changed) {
            reason = "prefix";
        } else if (limit.has_value() && limit.value() <= now) {
            reason = "expired";
        }
        if (!reason.empty()) {
            verified.skipped[reason] = verified.skipped[reason] + 1;
            continue;
        }
        std::string bytes = serialize(item.document.get());
        DescriptorHash hash = {.hex = sha256_hex(bytes)};
        std::string target = join(descriptors, hash.hex + ".xml");
        if (!path_exists(target)) {
            write_new_file(target, bytes);
        }
        verified.entities.push_back({
            .entity_id = item.entity_id,
            .hash = hash,
            .valid_limit = limit,
            .logos = logo_path_texts(item.document.get()),
        });
    }
    std::string sha256 = xml::finish_feed_reader(reader);
    if (sha256 != verified.body.hex) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::BODY_CHANGED,
            .message = "the body changed between the two passes",
        };
    }
    verified.publication = reader.root_publication;
}

// Writes the refused file of a body.
static void write_refused(const std::string &directory, const RefusedBody &refused) {
    write_file_atomically(directory, refused.body.hex + ".refused.json",
                          json::encode_refused(refused));
}

ExitStatus run_feed_verify(const FeedVerify &command) {
    PublishRequest request = load_request(command.request);
    const FeedSource &source = source_of(request, command.url);
    const std::string &body_path = command.body;
    const std::string &directory = command.verified;
    Time now = command.now;
    if (!is_directory(directory)) {
        throw StartError{"--verified is not a directory: " + directory};
    }
    TrustRecord trust = trust_record(source);

    // A body that was verified or refused with the same trust settings is not read again.
    std::optional<BodyHash> named = hash_of_name(body_path);
    if (named.has_value()) {
        std::string verified_path = join(join(directory, named.value().hex), "verified.json");
        std::optional<std::string> text = read_limited(verified_path, MAX_JSON_BYTES);
        if (text.has_value()) {
            try {
                VerifiedBody known = json::decode_verified(text.value(), verified_path);
                if (known.trust == trust && known.url == source.url &&
                    known.body == named.value()) {
                    log_event("info", "already_verified",
                              {{.name = "url", .text = source.url},
                               {.name = "body", .text = named.value().hex}});
                    return ExitStatus::OK;
                }
            } catch (const Refusal &refusal) {
                log_event("warning", "verified_json",
                          {{.name = "message", .text = refusal.message}});
            }
        }
        std::string refused_path = join(directory, named.value().hex + ".refused.json");
        std::optional<std::string> refused_text = read_limited(refused_path, MAX_JSON_BYTES);
        if (refused_text.has_value()) {
            try {
                RefusedBody known = json::decode_refused(refused_text.value(), refused_path);
                if (known.trust == trust && known.url == source.url) {
                    log_event("warning", "already_refused",
                              {{.name = "url", .text = source.url},
                               {.name = "body", .text = named.value().hex},
                               {.name = "detail", .text = known.detail}});
                    return ExitStatus::REFUSED;
                }
            } catch (const Refusal &refusal) {
                log_event("warning", "refused_json",
                          {{.name = "message", .text = refusal.message}});
            }
        }
    }

    std::string temporary = join(directory, ".verify-" + std::to_string(getpid()) + ".tmp");
    remove_tree(temporary);
    make_directory(temporary);
    std::string descriptors = join(temporary, "descriptors");
    make_directory(descriptors);
    // The name of the result: the SHA-256 that the name of the file gives, or that of its
    // bytes. Pass 1 and pass 2 must each read bytes with this SHA-256.
    BodyHash expected;
    if (named.has_value()) {
        expected = named.value();
    } else {
        std::optional<std::string> file_hash = file_sha256_hex(body_path);
        if (!file_hash.has_value()) {
            remove_tree(temporary);
            throw StartError{"the body cannot be read: " + body_path};
        }
        expected = {.hex = file_hash.value()};
    }
    VerifiedBody verified = {
        .url = source.url, .body = expected, .verified_at = now, .trust = trust};
    BodyHash hash = expected;
    try {
        BodyHash read_hash;
        verified.feed_valid_until = verify_pass(source, body_path, now, read_hash);
        if (!(read_hash == expected)) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::BODY_HASH,
                .message = "the bytes of the body are not those of its name",
            };
        }
        extract_pass(body_path, descriptors, now, verified);
    } catch (const Refusal &refusal) {
        remove_tree(temporary);
        if (refusal.reason == ErrorReason::INTERNAL_ERROR &&
            refusal_detail_is(refusal.detail, ErrorDetail::READ)) {
            throw;
        }
        write_refused(directory, {
                                     .url = source.url,
                                     .body = hash,
                                     .refused_at = now,
                                     .trust = trust,
                                     .reason = std::string(error_reason_text(refusal.reason)),
                                     .detail = std::string(refusal_detail_text(refusal.detail)),
                                     .message = refusal.message,
                                 });
        log_event("warning", "body_refused",
                  {{.name = "url", .text = source.url},
                   {.name = "body", .text = hash.hex},
                   {.name = "reason", .text = std::string(error_reason_text(refusal.reason))},
                   {.name = "detail", .text = std::string(refusal_detail_text(refusal.detail))},
                   {.name = "message", .text = refusal.message}});
        return ExitStatus::REFUSED;
    }

    std::string entities_text = json::encode_verified_entities(verified.entities);
    verified.entities_sha256 = sha256_hex(entities_text);
    write_new_file(join(temporary, "entities.jsonl"), entities_text);
    write_new_file(join(temporary, "verified.json"), json::encode_verified(verified));
    sync_directory(descriptors);
    sync_directory(temporary);
    std::string target = join(directory, verified.body.hex);
    // A directory of the same body with other trust settings is replaced. The host runs stage
    // B after stage A, so no reader has it open.
    if (path_exists(target)) {
        remove_tree(target);
    }
    rename_path(temporary, target);
    unlink(join(directory, verified.body.hex + ".refused.json").c_str());
    sync_directory(directory);
    log_event("info", "body_verified",
              {{.name = "url", .text = source.url},
               {.name = "body", .text = verified.body.hex},
               {.name = "descriptors", .number = static_cast<int64_t>(verified.entities.size())},
               {.name = "peak_kib", .number = peak_memory_kib()}});
    return ExitStatus::OK;
}
