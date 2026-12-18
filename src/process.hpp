// What the process knows after its start, for all requests: the settings, the local entity
// and the metadata directory. SPECIFICATION.md, section 13.
#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "decryption_keys.hpp"
#include "descriptor.hpp"
#include "keys.hpp"
#include "mode.hpp"
#include "settings.hpp"

// A descriptor of descriptor_model.hpp. Only local_descriptor() names it here, so a file
// that includes this header does not compile again when a struct of the descriptor changes.
struct SamlDescriptor;
struct MetadataPolicy;
struct VerificationPolicy;
struct CheckPolicy;
struct ContentPolicy;
struct SigningContext;
struct CreationContext;

struct ProcessState {
    // The mode of this process. LEGACY is the internal context of the C++ tests.
    Mode mode = Mode::LEGACY;
    Settings settings;
    // The local entity, as the XML of the descriptor has it, with has_key on each
    // certificate. The requests use this view.
    RoleDescriptor entity;
    // The SHA-256 of the bytes of the descriptor file.
    std::string descriptor_sha256;
    std::vector<PrivateKey> keys;
    std::vector<PrivateKey> retired_keys;
    // The key of `keys` and the certificate of `entity` that sign each message. Nothing before
    // the start.
    std::optional<SigningPair> signing;
    // The absolute path of the metadata directory.
    std::filesystem::path metadata_dir;
    // The open metadata directory, for the reads of the metadata files with openat2.
    FileDescriptor metadata_directory;
    // The certificates that sign the metadata of peers, from the setting
    // metadata.trust_certificate.
    std::vector<Certificate> metadata_trust;
    // The key managers for the keys that can decrypt a message. They belong to this process
    // state and are not shared by another state.
    DecryptionKeys decryption;
    // The publisher key and certificate of the publish mode.
    std::optional<PrivateKey> publisher_key;
    std::optional<Certificate> publisher_certificate;
};

// Does all the work of the start with the settings of the command line: reads the
// descriptor and the keys, pairs the keys with the certificates, and prepares the metadata
// directory. Throws StartError if something is not correct. After this call,
// process_state() gives the result. A mode with a role refuses a descriptor of another
// role.
void start_process(const Settings &settings, Mode mode = Mode::LEGACY);

// Starts the keyless metadata mode with its settings and metadata directory.
void start_metadata_process(const Settings &settings);

// The publisher key and certificate files of the publish mode.
struct PublisherPaths {
    std::filesystem::path key;
    std::filesystem::path certificate;
};

// Starts the publisher mode with the publisher key and its certificate.
void start_publish_process(const PublisherPaths &paths);

// The publisher key and certificate of the publish mode.
const PrivateKey &publisher_key();
const Certificate &publisher_certificate();

// The state that start_process made.
const ProcessState &process_state();

// The descriptor of the local entity that start_process read, with each certificate inline
// (resolve_descriptor). The file that uses it includes descriptor_model.hpp.
const SamlDescriptor &local_descriptor();

// Throws the Refusal "unsupported" if the local entity does not have the role `role`. A
// method that is for one role calls it first.
void expect_role(Role role);

// The metadata policy of the started process with the time `now`. The caller captures the
// time once for a request and gives the policy to the metadata and verification layers.
MetadataPolicy make_metadata_policy(int64_t now);

// The verification policy of the started process with the time `now`.
VerificationPolicy make_verification_policy(int64_t now);

// The checks policy of the started process with the time `now`.
CheckPolicy make_check_policy(int64_t now);

// The content policy of the started process.
ContentPolicy make_content_policy();

// The signing context of the started process.
SigningContext make_signing_context(int64_t now);

// The creation context of the started process with the time `now`.
CreationContext make_creation_context(int64_t now);
