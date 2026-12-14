// The JSON of `saml-glovebox feed verify` and `saml-glovebox publish`: the request, the files
// of the host, the verified directories and the manifests. SPECIFICATION.md, section 13.5.
// Each decode function refuses an object with a member that it does not know, a duplicate
// member, a missing member, or a member of a wrong type or range, with the Refusal
// "invalid_params".
// `path` is the path of the file: the message of the refusal names the file, the problem
// and the place of the value in the file, for example "the file /x/request.json has a
// value out of range at settings.keep_manifests". The JSON file of an entity is in
// entity_file.hpp.
#pragma once

#include <string>
#include <vector>

#include "../publish.hpp"

namespace json {

// The request, from its JSON text. The checks between members are the caller's.
PublishRequest decode_publish_request(const std::string &text, const std::string &path);

// The `url` of a source.json file of the host.
std::string decode_source_url(const std::string &text, const std::string &path);

// A body JSON file of the host. `hash` and `path` are not set: the caller knows them.
Body decode_body(const std::string &text, const std::string &path);

// verified.json, without the entities, which are in entities.jsonl.
std::string encode_verified(const VerifiedBody &verified);
VerifiedBody decode_verified(const std::string &text, const std::string &path);

// entities.jsonl of a verified directory: one JSON array for each line.
std::string encode_verified_entities(const std::vector<VerifiedEntity> &entities);
std::vector<VerifiedEntity> decode_verified_entities(const std::string &text,
                                                     const std::string &path);

// refused.json of a refused body.
std::string encode_refused(const RefusedBody &refused);
RefusedBody decode_refused(const std::string &text, const std::string &path);

// manifest.json of a manifest.
std::string encode_manifest(const Manifest &manifest);
Manifest decode_manifest(const std::string &text, const std::string &path);

// entities.jsonl of a manifest: one JSON array for each line.
std::string encode_manifest_entities(const std::vector<ManifestEntity> &entities);
std::vector<ManifestEntity> decode_manifest_entities(const std::string &text,
                                                     const std::string &path);

// logos.jsonl of a manifest: one [path, text] array for each line, in the order of `lines`.
std::string encode_logo_lines(const std::vector<LogoLine> &lines);

} // namespace json
