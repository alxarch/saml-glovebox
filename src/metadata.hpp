// The metadata of a peer, from the metadata directory. SPECIFICATION.md, section 9.
// The process only reads the directory. The caller writes the files.
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "descriptor.hpp"
#include "handles.hpp"
#include "limits.hpp"
#include "profiles/profiles.hpp"
#include "restrictions.hpp"
#include "value_prefix.hpp"
#include "xml/doc.hpp"

// The policy and the data of one read of the metadata of a peer. The caller gives every
// value: the verification and the metadata layer read no process state.
struct MetadataPolicy {
    const Limits &limits;
    const profiles::Selection &profiles;
    // The algorithms that the settings permit for the signature of a metadata file.
    const Restrictions &restrictions;
    // The metadata directory and its open descriptor.
    const std::filesystem::path &directory;
    const FileDescriptor &directory_fd;
    MetadataTrust trust = MetadataTrust::SIGNED;
    // The certificates that sign the metadata of peers, for trust SIGNED.
    const std::vector<Certificate> &trust_certificates;
    int64_t max_age_seconds = 0;
    bool require_valid_until = false;
    Role local_role = Role::SP;
    int64_t now = 0;
};

struct PeerMetadata {
    // The role of the peer that the file was read for.
    RoleDescriptor role;
    // The absolute path of the file.
    std::string path;
    // The SHA-256 of the bytes of the file that the process read.
    std::string sha256;
    // The validUntil attribute of the document, or "" if it has none.
    std::string valid_until;
    // The time from the last change of the file, in seconds.
    int64_t age_seconds = 0;
    // The certificates over the limit for a use, which the process does not use for it.
    size_t certificates_ignored = 0;
};

// The absolute path of the metadata file of an entity: the metadata directory, the SHA-1 of
// the entity ID as 40 hexadecimal digits, and ".xml". The entity ID is text of a message:
// it is never a part of the path.
std::string metadata_path(const std::filesystem::path &directory, const std::string &entity_id);

// Reads the metadata file of the peer `entity_id`, for the role that the local entity does
// not have. Throws the Refusal "metadata", with the
// cause, the entity and the path, if the directory has no file that can be used:
// - "missing": no file. "stale": the file is older than the maximum age. "expired":
//   validUntil is in the past. The caller writes a new file and sends the request again.
// - "invalid": the file breaks an XML rule, or is not the metadata of the entity.
// A role with no signing certificate is not an error here: a service provider that does not
// sign its requests has none.
PeerMetadata load_peer_metadata(const std::string &entity_id, const MetadataPolicy &policy);

// The role of a peer: the role that the local entity does not have.
Role peer_role(Role local_role);

// The metadata file of a peer, and its parsed document.
struct PeerDocument {
    PeerMetadata metadata;
    xml::Doc document;
    // The namespace prefixes that the verified metadata signature covers for the QNames of
    // attribute values (xsi:type). Unrestricted with metadata.trust: source. Not in a result.
    ValuePrefixCoverage value_prefix_coverage;
};

// Reads the metadata file of the peer `entity_id` for the role `peer`, with the rules and
// the errors of load_peer_metadata. A document without that role is "invalid". The result
// has the parsed document, for the facts that PeerMetadata does not have.
PeerDocument load_peer_document(const std::string &entity_id, Role peer,
                                const MetadataPolicy &policy);

// What check_metadata_document gets: a document, and what it must agree with.
struct MetadataToCheck {
    // The XML of the document.
    std::string bytes;
    // The entity ID that the root must have.
    std::string entity_id;
    // The certificates that can have signed the root.
    std::vector<Certificate> trust;
};

// Examines a metadata document with the rules that the process uses for the file of a peer
// (SPECIFICATION.md, sections 9.4 and 9.6), with the limits of the settings: the XML rules,
// a root md:EntityDescriptor with the necessary entity ID, a SAML 2.0 role descriptor
// that read_role_descriptor accepts (each one that the document has), a validUntil that is
// a time in UTC, and a valid signature of the root with one of the certificates. Throws a Refusal
// for the first rule that the document breaks. `descriptor.sign` calls it for each file that it
// signs (SPECIFICATION.md, section 13.5.2). The rules of a peer profile are not here: they
// come from the settings of the process that reads the file (profiles::check_peer_metadata),
// and that process can refuse a file that passes this function.
void check_metadata_document(const MetadataToCheck &metadata, const Limits &limits);
