// The JSON of the agnostic publication methods.
#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

#include "../publication.hpp"

namespace json {

FeedVerifyParams decode_feed_verify_params(const std::string &line);
DescriptorSignParams decode_descriptor_sign_params(const std::string &line);

std::string encode_feed_verify_result(const std::string &id, const FeedVerifyResult &result);
std::string encode_descriptor_sign_result(const std::string &id,
                                          const DescriptorSignResult &result);

std::string encode_publication_verified(const std::string &url, const std::string &body_sha256,
                                        const PublicationTrust &trust,
                                        const std::optional<std::string> &feed_valid_until,
                                        const std::optional<PublicationInfoParams> &publication,
                                        const std::map<std::string, int64_t> &skipped,
                                        const std::string &descriptors_sha256,
                                        int64_t descriptor_count);

std::string encode_publication_descriptor_line(const std::string &entity_id,
                                               const std::string &sha256,
                                               const std::optional<std::string> &valid_until,
                                               const std::vector<std::string> &roles,
                                               const std::vector<PublishedLogo> &logos);

std::string encode_publication_logo_lines(const std::map<std::string, std::string> &logos);

std::string encode_descriptor_sign_sidecar(const std::string &signed_sha256,
                                           const std::string &valid_until,
                                           const std::string &certificate_sha256,
                                           const std::string &certificate_not_after,
                                           const std::optional<PublicationInfoParams> &removed,
                                           const EntityFacts &facts,
                                           const std::vector<PublishedLogo> &logos);

// The body hash and the root publication of verified.json of a feed bundle. Throws an
// internal error if the file does not have the form that feed.verify writes.
VerifiedBundle decode_verified_bundle(const std::string &text);

std::string canonical_verify_key(const std::string &url, const PublicationTrust &trust);
std::string canonical_sign_inputs(const SignInputs &inputs);

} // namespace json
