// The settings of the process. SPECIFICATION.md, section 13.3.
//
// Most settings are command line options, and a JSON file (--settings FILE) can give the
// same settings. The `profile` and `feed.sources` settings are objects that only the file
// can give. Each path of a file or a folder and the setting sandbox are only
// options: the settings file names no path and cannot turn the restrictions off, so the
// process knows each file that it reads before it opens the settings file. One table,
// setting_definitions(), defines each setting and the role modes that use it. The options, the
// file, the help and process.describe come from that table: a mode refuses a setting that its
// column does not have. A settings file names its mode in the field `mode`. settings.schema.json,
// the JSON Schema of the file, has one branch for each mode with the settings of its column, and a
// test compares the schema and the table.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <map>

#include "limits.hpp"
#include "mode.hpp"
#include "profiles/profiles.hpp"
#include "restrictions.hpp"
#include "words.hpp"

enum class SettingType {
    INTEGER,     // A whole number from `minimum` to `maximum`.
    BOOLEAN,     // "true" or "false".
    CHOICE,      // One of `choices`.
    CHOICE_LIST, // One or more of `choices`. The option can be given more than one time.
    PATH,        // The path of a file or a directory.
    PATH_LIST,   // Paths. The option can be given more than one time.
    // Key files, each one with the hash of its public key: SHA256:FILE. The option can be
    // given more than one time.
    HASHED_PATH_LIST,
    TEXT,    // A text that is not empty.
    PROFILE, // The profile object of the settings file. It has no command line option.
    // The restrictions object of the settings file. It has no command line option.
    RESTRICTIONS,
    SOURCES, // The feed source map of the settings file. It has no command line option.
};

struct SettingDefinition {
    // The place of the setting in the file, with dots: "process.max_requests". The option is
    // the same text with `-` in the place of `.` and `_`: --process-max-requests.
    std::string path;
    SettingType type;
    // The value if no option and no file gives one. "" is "no value".
    std::string default_value;
    int64_t minimum;
    int64_t maximum;
    std::vector<std::string> choices;
    std::string description;
    // The role modes that use the setting: the column of the mode. Each other mode refuses
    // the setting at start, and its help does not name it.
    std::vector<Mode> modes;
};

// The table of all settings.
const std::vector<SettingDefinition> &setting_definitions();

// The option of the setting at `path`: `--metadata-max-age-seconds` for
// `metadata.max_age_seconds`.
std::string option_name(const std::string &path);

// True if the setting is only a command line option: a path, or sandbox. The
// settings file refuses it.
bool is_option_only(const SettingDefinition &definition);

// True if the setting is an object with a reader of its own: it is only in the settings file
// and has no command line option.
bool is_file_object(const SettingDefinition &definition);

// True if the column of `mode` in the table has the setting at `path`.
bool mode_uses_setting(Mode mode, const std::string &path);

// The option --sandbox: the restrictions that the process puts on itself (SPECIFICATION.md,
// section 4.7). The process does not start if the kernel refuses one of them.
enum class SandboxLevel {
    // The seccomp filters and the Landlock file restrictions.
    FULL,
    // The seccomp filters only: for a kernel with no Landlock.
    SYSCALLS,
    // No restriction.
    OFF,
};

// One pinned certificate of a feed source. The settings file states the certificate by its
// fingerprint, and names the file that has it.
struct FeedCertificateSetting {
    // The SHA-256 of the DER bytes of the certificate, 64 lowercase hexadecimal digits.
    std::string sha256;
    // The PEM file: an absolute path, or a path relative to the folder of
    // --feed-certificates-dir. The file must be beneath that folder.
    std::string path;
};

// One retired key of --retired-key SHA256:FILE.
struct RetiredKeySetting {
    // The SHA-256 of the DER SubjectPublicKeyInfo of the key, 64 lowercase hexadecimal digits.
    std::string sha256;
    // The PEM file of the private key.
    std::string path;
};

// The trust decision of one feed source of the setting feed.sources: the pinned
// certificates that sign the root of a feed of the source, or the trust of the operator.
struct FeedSourceSetting {
    // True: the root of the feed must have a signature of one of `certificates`.
    // False ("configured"): the operator vouches for the source, and no signature is read.
    bool signature = true;
    // The pinned certificates, 1 to 16.
    std::vector<FeedCertificateSetting> certificates;
    bool require_valid_until = true;
};

// The values of all settings, after the defaults, the file and the options.
struct Settings {
    // The SHA-256 of the bytes of the settings file, or nothing without --settings. It does
    // not cover the options, which override the file.
    std::optional<std::string> file_sha256;
    std::string descriptor;
    // The folder of the certificate files of the descriptor. "" for the directory of the
    // descriptor.
    std::string certificates_dir;
    // The files of the active keys, and the retired keys, in the order of the options.
    std::vector<std::string> active_keys;
    std::vector<RetiredKeySetting> retired_keys;
    Limits limits;
    // The requests after which the process stops. 0 is no limit.
    int64_t max_requests = 0;
    // sandbox: the restrictions that the process puts on itself.
    SandboxLevel sandbox = SandboxLevel::FULL;
    // "" for the default directory.
    std::string metadata_dir;
    // 0 is no limit.
    int64_t metadata_max_age_seconds = 0;
    bool metadata_require_valid_until = false;
    // The effective trust decision. read_settings sets it from metadata.trust and the
    // certificates: signed when certificates exist, source only when set explicitly.
    MetadataTrust metadata_trust = MetadataTrust::SIGNED;
    // The certificates that sign the metadata of peers. Signed mode needs one at least.
    std::vector<std::string> metadata_trust_certificates;
    // metadata.signature_algorithms and metadata.digest_algorithms: the algorithms of the
    // signature of a metadata file. Its other lists are absent.
    Restrictions metadata_restrictions;
    bool decrypt_signed_only = false;
    // The period of the metadata of metadata.sign, in seconds. Nothing: the process does
    // not have the method.
    std::optional<int64_t> self_metadata_valid_for_seconds;
    // The padding of an RSA signature that the process makes. ECDSA signatures do not use
    // it. PSS is checked against the type of the signing key at start.
    RsaPadding signature_rsa_padding = RsaPadding::PKCS1;
    // For a response that the process builds.
    ResponseSign response_signing = ResponseSign::BOTH;
    EncryptAssertions response_encryption = EncryptAssertions::IF_SUPPORTED;
    DataEncryption response_encryption_algorithm = DataEncryption::AES256_GCM;
    // How the session key of an encrypted assertion goes to the service provider.
    KeyTransportAlgorithm response_key_transport = KeyTransportAlgorithm::RSA_OAEP_MGF1P;
    int64_t clock_skew_seconds = 0;
    int64_t max_message_age_seconds = 0;
    bool allow_unsolicited = false;
    bool enforce_audience = true;
    bool enforce_destination_when_signed = true;
    bool enforce_authn_statement = true;
    // The interoperability profile of each peer, and the default profile. The caller
    // never selects a profile.
    profiles::Selection profile;
    // The algorithms that the incoming messages of each peer can have, in addition to the
    // rules of its profile. The caller never selects them.
    RestrictionSelection restrictions;
    // Nothing: the descriptor decides. RESPONSE or ASSERTIONS: a stricter policy than that
    // of the descriptor.
    std::optional<SignaturePolicy> verification_signature_policy;
    // The feed sources of the feed mode, by exact URL.
    std::map<std::string, FeedSourceSetting> feed_sources;
    // The folder of the feed bodies that feed.verify reads, and the store that feed.verify
    // writes and descriptor.sign reads and writes.
    std::string feed_input_dir;
    std::string store_dir;
    // The folder of the pinned certificate files of the feed sources. "" if no option
    // gave it.
    std::string feed_certificates_dir;
    // The publisher key and certificate of the publish mode.
    std::string publisher_key;
    std::string publisher_certificate;
    // The publisher policy of the publish mode. Nothing: descriptor.sign adds no MDRPI
    // publication, or changes no logo.
    std::optional<std::string> mdrpi_publisher;
    std::optional<std::string> assets_base_url;
    // The longest validity of a signed descriptor, from the `now` of the request.
    int64_t publish_max_validity_seconds = 0;
    // The paths of the settings that the options or the file gave.
    std::vector<std::string> given_settings;
};

// What the command line alone gives: the options, and with them each path that the process
// reads and the decision to restrict itself. No file is read for it.
struct StartOptions {
    // The path of each setting that an option gave, with its values as text.
    std::map<std::string, std::vector<std::string>> values;
    // The file of --settings, or "".
    std::string settings_file;
    // sandbox.
    SandboxLevel sandbox = SandboxLevel::FULL;
    // The files and the folders of the options. "" for a path that no option gave.
    std::string descriptor;
    std::string certificates_dir;
    std::vector<std::string> active_keys;
    std::vector<RetiredKeySetting> retired_keys;
    std::string metadata_dir;
    std::vector<std::string> metadata_trust_certificates;
    std::string feed_input_dir;
    std::string feed_certificates_dir;
    std::string store_dir;
    std::string publisher_key;
    std::string publisher_certificate;
};

// Reads the command line options of `mode` (without the name of the program). Reads no
// file. Throws StartError for an option that is not known, an option of a setting that the
// column of the mode does not have, a value of a wrong type and a value out of range.
StartOptions read_start_options(Mode mode, const std::vector<std::string> &options);

// Reads the settings of `mode` from the options and from the file of --settings. An option
// overrides the file. Throws StartError for a field of the file that is not known or that
// is only an option, a setting that the column of the mode does not have, a value of a
// wrong type, a value out of range, and a necessary setting of the mode that is missing.
Settings read_settings(Mode mode, const StartOptions &options);

// read_start_options and read_settings together.
Settings read_settings(Mode mode, const std::vector<std::string> &options);

// The usage of the necessary settings of a mode, for the usage line of the help:
// "--descriptor FILE --active-key FILE".
std::string required_settings_usage(Mode mode);

// The options of the help of the commands with settings: --settings, and one entry for each
// setting of the column of `mode`. Nothing: each setting, with the modes that use it.
std::string settings_help_text(std::optional<Mode> mode);

// The JSON Schema of the settings file: the bytes of settings.schema.json.
std::string settings_schema_text();
