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

std::string encode_publication_verified(const VerifiedFile &verified);
std::string encode_publication_descriptor_line(const DescriptorLine &line);
std::string encode_publication_skipped_line(const SkippedLine &line);
std::string encode_publication_logo_lines(const std::map<std::string, std::string> &logos);
std::string encode_descriptor_sign_sidecar(const SignSidecar &sidecar, const EntityFacts &facts);

// The body hash and the root publication of verified.json of a feed bundle. Throws an
// internal error if the file does not have the form that feed.verify writes.
VerifiedBundle decode_verified_bundle(const std::string &text);

std::string canonical_verify_key(const std::string &url, const PublicationTrust &trust);
std::string canonical_sign_inputs(const SignInputs &inputs);

} // namespace json
