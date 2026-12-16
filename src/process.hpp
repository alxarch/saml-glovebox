// What the process knows after its start, for all requests: the settings, the local entity
// and the metadata directory. SPECIFICATION.md, section 13.
#pragma once

#include <optional>
#include <string>
#include <vector>

#include "descriptor.hpp"
#include "decryption_keys.hpp"
#include "keys.hpp"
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
    std::string metadata_dir;
    // The open metadata directory, for the reads of the metadata files with openat2.
    FileDescriptor metadata_directory;
    // The certificates that sign the metadata of peers, from the setting
    // metadata.trust_certificate.
    std::vector<Certificate> metadata_trust;
    // The key managers for the keys that can decrypt a message. They belong to this process
    // state and are not shared by another state.
    DecryptionKeys decryption;
};

// Does all the work of the start with the settings of the command line: reads the
// descriptor and the keys, pairs the keys with the certificates, and prepares the metadata
// directory. Throws StartError if something is not correct. After this call,
// process_state() gives the result.
void start_process(const Settings &settings);

// The state that start_process made.
const ProcessState &process_state();

// The descriptor of the local entity that start_process read, with each certificate inline
// (resolve_descriptor). The file that uses it includes descriptor_model.hpp.
const SamlDescriptor &local_descriptor();

// Throws the Refusal "unsupported" if the local entity does not have the role `role`. A
// method that is for one role calls it first.
void expect_role(Role role);

// The limits of the settings of the process.
const Limits &limits();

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

// Gives the limits of the settings their default values (SPECIFICATION.md, section 11), for
// a command that reads XML with the rules of the process but does not start it:
// `saml-glovebox publish`.
void use_default_limits();
