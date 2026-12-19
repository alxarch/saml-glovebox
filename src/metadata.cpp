#include "metadata.hpp"

#include <cstdint>
#include <filesystem>

#include "files.hpp"
#include "limits.hpp"
#include "log.hpp"
#include "metadata_file.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
#include "signature.hpp"
#include "times.hpp"
#include "xml/xml.hpp"

// The name of the metadata file of an entity: the SHA-1 of the entity ID and ".xml".
static std::string metadata_file_name(const std::string &entity_id) {
    return sha1_hex(entity_id) + ".xml";
}

std::string metadata_path(const std::filesystem::path &directory, const std::string &entity_id) {
    return (directory / metadata_file_name(entity_id)).string();
}

// Keeps the first `limit` certificates of `role` for each use, in document order. Each signing
// certificate is one more try for a signature that does not verify. A certificate with the two
// uses counts for each of them, and it can keep one use and lose the other.
static void limit_certificates(RoleDescriptor &role, PeerMetadata &metadata, int64_t limit) {
    std::vector<Certificate> used;
    int64_t signing = 0;
    int64_t encryption = 0;
    for (Certificate certificate : role.certificates) {
        bool ignored = false;
        if (certificate.for_signing) {
            certificate.for_signing = signing < limit;
            ignored = ignored || !certificate.for_signing;
            signing = signing + 1;
        }
        if (certificate.for_encryption) {
            certificate.for_encryption = encryption < limit;
            ignored = ignored || !certificate.for_encryption;
            encryption = encryption + 1;
        }
        if (ignored) {
            metadata.certificates_ignored = metadata.certificates_ignored + 1;
        }
        if (certificate.for_signing || certificate.for_encryption) {
            used.push_back(certificate);
        }
    }
    role.certificates = used;
}

// The coverage of the value prefixes of the metadata document: unrestricted in source mode,
// which the settings accept only when they name no trust certificate, or the effective
// PrefixList of the root signature if it is valid with one of the trust certificates. The
// signature rules of a message apply: one reference to the root, the permitted transforms
// and algorithms. The signature covers the whole document, so its PrefixList applies to every
// descendant. Nothing if the signature is absent or not valid.
static std::optional<ValuePrefixCoverage>
metadata_signature_coverage(xmlDoc *document, const MetadataPolicy &policy) {
    switch (policy.trust) {
    case MetadataTrust::SOURCE:
        return ValuePrefixCoverage::unrestricted();
    case MetadataTrust::SIGNED:
        break;
    }
    xml::register_ids(document);
    xml::Node root = xml::root_of(document);
    std::optional<xml::Node> signature = root.find_one_child(xml::DSIG.Signature);
    if (!signature.has_value()) {
        return std::nullopt;
    }
    SigningCertificates certificates = prepare_certificates(policy.trust_certificates);
    SignatureResult result = verify_signature({
        .element = root,
        .signature = signature.value(),
        .position = ElementPosition::ROOT,
        .certificates = certificates,
        .limits = policy.limits,
    });
    const ValidSignature *valid = valid_signature(result);
    if (valid == nullptr) {
        return std::nullopt;
    }
    return ValuePrefixCoverage::from_prefixes(valid->coverage.value_prefixes);
}

Role peer_role(Role local_role) {
    // The compiler stops if a role has no `case` here.
    switch (local_role) {
    case Role::SP:
        return Role::IDP;
    case Role::IDP:
        return Role::SP;
    }
    return Role::IDP;
}

PeerMetadata load_peer_metadata(const std::string &entity_id, const MetadataPolicy &policy) {
    return load_peer_document(entity_id, peer_role(policy.local_role), policy).metadata;
}

PeerDocument load_peer_document(const std::string &entity_id, Role peer,
                                const MetadataPolicy &policy) {
    PeerDocument result;
    PeerMetadata &metadata = result.metadata;
    const std::string name = metadata_file_name(entity_id);
    metadata.path = metadata_path(policy.directory, entity_id);

    MetadataFile file = read_metadata_file(policy.directory_fd.value, name, MAX_METADATA_BYTES);
    switch (file.status) {
    case MetadataFileStatus::OK:
        break;
    case MetadataFileStatus::MISSING:
        throw metadata_error(
            {.cause = MetadataCause::MISSING, .entity = entity_id, .path = metadata.path},
            "the metadata directory has no file for the entity");
    case MetadataFileStatus::TOO_LARGE:
        throw metadata_error(
            {.cause = MetadataCause::INVALID, .entity = entity_id, .path = metadata.path},
            "the metadata file of the entity is too large");
    case MetadataFileStatus::UNREADABLE:
        throw metadata_error(
            {.cause = MetadataCause::INVALID, .entity = entity_id, .path = metadata.path},
            "the metadata file of the entity cannot be read");
    case MetadataFileStatus::READ_ERROR:
        throw metadata_error(
            {.cause = MetadataCause::INVALID, .entity = entity_id, .path = metadata.path},
            "the metadata file of the entity cannot be read to the end");
    }

    metadata.age_seconds = policy.now - file.modified_seconds;
    if (metadata.age_seconds < 0) {
        metadata.age_seconds = 0;
    }
    int64_t max_age = policy.max_age_seconds;
    if (max_age > 0 && metadata.age_seconds > max_age) {
        throw metadata_error(
            {.cause = MetadataCause::STALE, .entity = entity_id, .path = metadata.path},
            "the metadata file of the entity is too old");
    }
    RoleDescriptor role;
    std::optional<ValuePrefixCoverage> value_prefix_coverage;
    try {
        result.document = xml::parse(file.bytes, MAX_METADATA_BYTES, policy.limits);
        xml::Node root = xml::root_of(result.document.get());
        role = read_role_descriptor(root, peer);
        metadata.valid_until =
            root.attr("validUntil").transform(trim).transform(copy_text).value_or("");
        value_prefix_coverage = metadata_signature_coverage(result.document.get(), policy);
    } catch (const Refusal &refusal) {
        // A fault of a library is not a fault of the metadata file: keep the internal
        // error, so that the caller does not report a bad source or ask for a new file.
        if (refusal.reason == ErrorReason::INTERNAL_ERROR) {
            throw;
        }
        // A file without the role of the method is not a bad file: the method selects the
        // role and the message selects the entity. Thus a message can cause `no_role`, and
        // the caller must not remove the file for it.
        if (refusal_detail_is(refusal.detail, ErrorDetail::NO_ROLE)) {
            throw metadata_error(
                {.cause = MetadataCause::NO_ROLE, .entity = entity_id, .path = metadata.path},
                refusal.message);
        }
        // The message of the XML rule tells the operator what is wrong with the file.
        throw metadata_error(
            {.cause = MetadataCause::INVALID, .entity = entity_id, .path = metadata.path},
            refusal.message);
    }

    // The profile of the peer, from the settings by the entity ID. It adds the document,
    // key and role rules of the profile.
    profiles::check_peer_metadata({
        .profile = profiles::for_peer(policy.profiles, entity_id),
        .root = xml::root_of(result.document.get()),
        .role = role,
        .entity = entity_id,
        .path = metadata.path,
    });

    if (!value_prefix_coverage.has_value()) {
        throw metadata_error(
            {.cause = MetadataCause::SIGNATURE, .entity = entity_id, .path = metadata.path},
            "the metadata file has no valid signature of a trust certificate");
    }
    result.value_prefix_coverage = value_prefix_coverage.value();
    // A source that gives the document of a different entity cannot put it in the place of
    // this one: the entity ID of the file must be the entity that was asked for.
    if (role.entity_id != entity_id) {
        throw metadata_error(
            {.cause = MetadataCause::INVALID, .entity = entity_id, .path = metadata.path},
            "the metadata file is for a different entity");
    }

    // With the setting, validUntil is the hard limit of a file whose age the caller extends
    // when its source is down: a file with none cannot be used.
    if (metadata.valid_until.empty() && policy.require_valid_until) {
        throw metadata_error(
            {.cause = MetadataCause::INVALID, .entity = entity_id, .path = metadata.path},
            "the metadata file has no validUntil");
    }
    if (!metadata.valid_until.empty()) {
        std::optional<int64_t> valid_until = parse_utc_time(metadata.valid_until);
        if (!valid_until.has_value()) {
            throw metadata_error(
                {.cause = MetadataCause::INVALID, .entity = entity_id, .path = metadata.path},
                "the validUntil of the metadata is not a time in UTC");
        }
        if (!is_later_than(valid_until.value(), policy.now)) {
            throw metadata_error(
                {.cause = MetadataCause::EXPIRED, .entity = entity_id, .path = metadata.path},
                "the metadata of the entity is not valid at this time");
        }
    }

    limit_certificates(role, metadata, policy.limits.certificates);
    if (metadata.certificates_ignored > 0) {
        log_event("warning", "certificates_ignored",
                  {
                      {.name = "entity", .text = entity_id},
                      {.name = "certificates",
                       .number = static_cast<int64_t>(metadata.certificates_ignored)},
                  });
    }

    metadata.role = role;
    return result;
}

void check_metadata_document(const MetadataToCheck &metadata, const Limits &limits) {
    xml::Doc document = xml::parse(metadata.bytes, MAX_METADATA_BYTES, limits);
    xml::Node root = xml::root_of(document.get());
    std::vector<Role> roles;
    for (Role role : {Role::SP, Role::IDP}) {
        try {
            RoleDescriptor descriptor = read_role_descriptor(root, role);
            if (descriptor.entity_id != metadata.entity_id) {
                throw malformed_error(ErrorDetail::ENTITY_ID,
                                      "the document is for a different entity");
            }
            roles.push_back(role);
        } catch (const Refusal &refusal) {
            if (!refusal_detail_is(refusal.detail, ErrorDetail::NO_ROLE)) {
                throw;
            }
        }
    }
    if (roles.empty()) {
        throw malformed_error(ErrorDetail::NO_ROLE, "the document has no SAML 2.0 role descriptor");
    }
    std::optional<std::string_view> valid_until = root.attr("validUntil").transform(trim);
    if (valid_until.has_value() && !parse_utc_time(valid_until.value()).has_value()) {
        throw malformed_error(ErrorDetail::VALID_UNTIL,
                              "the validUntil of the metadata is not a time in UTC");
    }
    xml::register_ids(document.get());
    std::optional<xml::Node> signature = root.find_one_child(xml::DSIG.Signature);
    if (!signature.has_value()) {
        throw signature_error(ErrorDetail::MISSING, "the document has no signature of its root");
    }
    SigningCertificates certificates = prepare_certificates(metadata.trust);
    SignatureResult result = verify_signature({
        .element = root,
        .signature = signature.value(),
        .position = ElementPosition::ROOT,
        .certificates = certificates,
        .limits = limits,
    });
    if (!is_valid_signature(result)) {
        throw signature_error(ErrorDetail::INVALID, "the signature of the root is not valid");
    }
}
