// The publication methods: feed.verify in the feed mode and descriptor.sign in the publish
// mode. SPECIFICATION.md, section 13.5. Each mode fixes its context at start: the feed
// sources and the folders of feed, the publisher key, the store and the publisher policy of
// publish. A request names one item of work.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "algorithms.hpp"
#include "descriptor.hpp"
#include "keys.hpp"
#include "limits.hpp"

struct EntityFacts;

// The trust decision of one feed source, from the setting feed.sources.
struct PublicationTrust {
    bool signature = true;
    std::vector<Certificate> certificates;
    // The SHA-256 of the DER of each certificate, in byte order.
    std::vector<std::string> certificate_sha256;
    bool require_valid_until = true;
};

// The context of feed.verify: fixed at the start of the feed mode.
struct FeedContext {
    // The feed sources, by exact URL.
    const std::map<std::string, PublicationTrust> &sources;
    // The open input folder (read only) and the open store.
    int32_t input_dir = -1;
    int32_t store = -1;
    Limits limits;
};

// The context of descriptor.sign: fixed at the start of the publish mode.
struct PublishContext {
    const PrivateKey &key;
    const Certificate &certificate;
    // The open store.
    int32_t store = -1;
    Limits limits;
    // The publisher of the MDRPI publication. Nothing: no publication.
    std::optional<std::string> mdrpi_publisher;
    // The start of each changed logo URL. Nothing: no logo changes.
    std::optional<std::string> assets_base_url;
    int64_t max_validity_seconds = 0;
};

struct FeedVerifyParams {
    int64_t version = 1;
    // The exact URL of a source of feed.sources.
    std::string url;
    // The relative name of the feed body beneath the input folder.
    std::string input;
};

struct FeedVerifyResult {
    int64_t version = 1;
    std::string body_sha256;
    std::string verify_key;
    std::string out;
    int64_t descriptor_count = 0;
    std::string descriptors_sha256;
    // The number of descriptors of the feed that are not in the bundle: the lines of
    // skipped.jsonl.
    int64_t skipped_count = 0;
    std::string verified_sha256;
    std::optional<std::string> feed_valid_until;
};

struct MdrpiParams {
    std::string publisher;
    std::string creation_instant;
    std::string publication_id;
};

struct PublicationInfoParams {
    std::string publisher;
    std::optional<std::string> creation_instant;
    std::optional<std::string> publication_id;
};

struct PublishedLogo {
    std::string path;
    std::string text;
};

struct DescriptorSignParams {
    int64_t version = 1;
    // The feed bundle in the store, by content address: feeds/<body_sha256>/<verify_key>.
    std::string body_sha256;
    std::string verify_key;
    // The descriptor of the bundle: descriptors/<descriptor_sha256>.xml.
    std::string descriptor_sha256;
    std::string now_text;
    int64_t now = 0;
    // The MDRPI values of the release. Both are present only if the process has the setting
    // mdrpi.publisher.
    std::optional<std::string> publication_id;
    std::optional<std::string> creation_instant;
};

// The signing inputs of descriptor.sign: sign_inputs_key is the SHA-256 of their canonical
// JSON (SPECIFICATION.md, section 13.5.2).
struct SignInputs {
    std::optional<std::string> assets_base_url;
    std::string certificate_sha256;
    std::string descriptor_sha256;
    // The publication of the root of the feed, from verified.json of the bundle.
    std::optional<PublicationInfoParams> feed_publication;
    std::optional<MdrpiParams> mdrpi;
    SignatureMethod signature_method = SignatureMethod::RSA_SHA256;
    std::string valid_until;
};

// The content of verified.json of a feed bundle.
struct VerifiedFile {
    std::string url;
    std::string body_sha256;
    PublicationTrust trust;
    std::optional<std::string> feed_valid_until;
    std::optional<PublicationInfoParams> publication;
    // The number of skipped descriptors for each reason.
    std::map<std::string, int64_t> skipped;
    // The hash of skipped.jsonl: one line for each skipped descriptor.
    std::string skipped_sha256;
    int64_t descriptor_count = 0;
    std::string descriptors_sha256;
};

// One line of skipped.jsonl of a feed bundle: a descriptor of the feed that is not in the
// bundle. The host decides what it does for the entity.
struct SkippedLine {
    // The entityID of the descriptor. Nothing if the descriptor has none, or one that is
    // too long.
    std::optional<std::string> entity_id;
    // The stable word of the cause: a word of feed.verify, or the detail of the refusal of
    // the metadata reader.
    std::string reason;
    // English text for the operator.
    std::string message;
};

// One line of descriptors.jsonl of a feed bundle.
struct DescriptorLine {
    std::string entity_id;
    std::string sha256;
    std::optional<std::string> valid_until;
    std::vector<std::string> roles;
    std::vector<PublishedLogo> logos;
};

// The content of result.json of a signed descriptor, but for its facts.
struct SignSidecar {
    std::string signed_sha256;
    std::string valid_until;
    std::string certificate_sha256;
    std::string certificate_not_after;
    std::optional<PublicationInfoParams> removed_publication;
    std::vector<PublishedLogo> logos;
};

// What descriptor.sign reads from verified.json of a feed bundle.
struct VerifiedBundle {
    std::string body_sha256;
    std::optional<PublicationInfoParams> publication;
};

struct DescriptorSignResult {
    int64_t version = 1;
    std::string descriptor_sha256;
    std::string certificate_sha256;
    std::string sign_inputs_key;
    std::string out;
    std::string signed_sha256;
    std::string valid_until;
    std::string result_sha256;
};

FeedVerifyResult feed_verify_method(const FeedVerifyParams &params, const FeedContext &context);
DescriptorSignResult descriptor_sign_method(const DescriptorSignParams &params,
                                            const PublishContext &context);
