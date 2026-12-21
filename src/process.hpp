// What the process knows after its start, for all requests: the mode, the settings, and the
// context of the mode: the local entity and the metadata folder (sp, idp), the metadata
// folder (peers), the feed sources and the folders (feed), or the publisher key and the store
// (publish). SPECIFICATION.md, sections 4.1 and 13.
#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "decryption_keys.hpp"
#include "descriptor.hpp"
#include "keys.hpp"
#include "mode.hpp"
#include "publication.hpp"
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
    // The mode of this process.
    Mode mode = Mode::SP;
    Settings settings;
    // The local entity, as the XML of the descriptor has it, with has_key on each
    // certificate. The requests use this view.
    RoleDescriptor entity;
    // The SHA-256 of the bytes of the descriptor file.
    std::string descriptor_sha256;
    PrivateKeySet private_keys;
    // The role of each key after pairing it with the descriptor. Nothing before the start.
    std::optional<KeyPlan> key_plan;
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
    // The feed sources of the feed mode, by exact URL, with their certificates.
    std::map<std::string, PublicationTrust> feed_sources;
    // The input folder of the feed mode, and the store of the feed and publish modes:
    // opened at start, and each file access of a request is beneath them.
    std::string feed_input_dir;
    FileDescriptor feed_input_directory;
    std::string store_dir;
    FileDescriptor store_directory;
    // The publisher key and certificate of the publish mode.
    std::optional<PrivateKey> publisher_key;
    std::optional<Certificate> publisher_certificate;
};

// Does all the work of the start of `mode` with the settings of the command line. sp and idp
// read the descriptor and the keys, pair the keys with the certificates, and
// prepare the metadata folder; peers prepares the metadata folder; feed reads the
// certificates of the feed sources and opens the input folder and the store; publish reads
// the publisher key and certificate and opens the store. Throws StartError if something is
// not correct. After this call, process_state() gives the result. A mode with a role refuses
// a descriptor of another role.
void start_process(const Settings &settings, Mode mode);

// Puts the file restriction of the start on the process (restrict_files_of_start), from
// the command line alone and before the process opens a file: the settings file, the
// descriptor and the keys are read after it. The process can then open only the files and
// the folders that the options name: the settings file, the directory of the descriptor
// (a certificate file of the descriptor is beneath it) or the descriptor and the folder of
// --certificates-dir, each key file, the metadata folder and its trust certificates, the
// folders of the feed, the publisher key and certificate, and the store. Throws StartError
// if the metadata folder is not correct or no option names it in a mode that reads peer
// metadata, and if the kernel has no Landlock.
void restrict_start_files(const StartOptions &options, Mode mode);

// The context of feed.verify in the started feed mode.
FeedContext make_feed_context();

// The context of descriptor.sign in the started publish mode.
PublishContext make_publish_context();

// The publisher key and certificate of the publish mode.
const PrivateKey &publisher_key();
const Certificate &publisher_certificate();

// The state that start_process made.
const ProcessState &process_state();

// The descriptor of the local entity that start_process read, with each certificate inline
// (resolve_descriptor). The file that uses it includes descriptor_model.hpp.
const SamlDescriptor &local_descriptor();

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
