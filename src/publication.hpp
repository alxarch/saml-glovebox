// The agnostic publication methods: feed.verify in the metadata mode and descriptor.sign
// in the publish mode. SPECIFICATION.md, section 13.5.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "algorithms.hpp"
#include "descriptor.hpp"

// The trust decision of one feed source, from the request.
struct EntityFacts;

struct PublicationTrust {
    bool signature = true;
    std::vector<Certificate> certificates;
    // The SHA-256 of the DER of each certificate, in byte order.
    std::vector<std::string> certificate_sha256;
    bool require_valid_until = true;
};

struct FeedVerifyParams {
    int64_t version = 1;
    std::string input;
    std::string out_dir;
    std::string url;
    PublicationTrust trust;
};

struct FeedVerifyResult {
    int64_t version = 1;
    std::string body_sha256;
    std::string verify_key;
    std::string out;
    int64_t descriptor_count = 0;
    std::string descriptors_sha256;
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
    std::string input;
    std::string out_dir;
    std::string now_text;
    int64_t now = 0;
    std::string max_valid_until_text;
    int64_t max_valid_until = 0;
    SignatureMethod signature_method = SignatureMethod::RSA_SHA256;
    std::optional<MdrpiParams> mdrpi;
    std::optional<PublicationInfoParams> feed_publication;
    std::optional<std::string> assets_base_url;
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

FeedVerifyResult feed_verify_method(const FeedVerifyParams &params);
DescriptorSignResult descriptor_sign_method(const DescriptorSignParams &params);
