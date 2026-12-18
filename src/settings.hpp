// The settings of the process. SPECIFICATION.md, section 13.3.
//
// Most settings are command line options, and a JSON file (--settings FILE) can give the
// same settings. The `profile` setting is an object that only the file can give. One table,
// setting_definitions(), defines each setting. The options, the file and the help come from
// that table. settings.schema.json, the JSON Schema of the file, states the same settings,
// and a test compares the schema and the table.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "limits.hpp"
#include "profiles/profiles.hpp"
#include "words.hpp"

enum class SettingType {
    INTEGER,   // A whole number from `minimum` to `maximum`.
    BOOLEAN,   // "true" or "false".
    CHOICE,    // One of `choices`.
    PATH,      // The path of a file or a directory.
    PATH_LIST, // Paths. The option can be given more than one time.
    PROFILE,   // The profile object of the settings file. It has no command line option.
};

struct SettingDefinition {
    // The place of the setting in the file, with dots: "limits.request_ms". The option is
    // the same text with `-` in the place of `.` and `_`: --limits-request-ms.
    std::string path;
    SettingType type;
    // The value if no option and no file gives one. "" is "no value".
    std::string default_value;
    int64_t minimum;
    int64_t maximum;
    std::vector<std::string> choices;
    std::string description;
};

// The table of all settings.
const std::vector<SettingDefinition> &setting_definitions();

// The values of all settings, after the defaults, the file and the options.
struct Settings {
    std::string descriptor;
    // The key directories. "" for no retired key directory.
    std::string active_keys;
    std::string retired_keys;
    int64_t request_ms = 0;
    Limits limits;
    // The requests after which the process stops. 0 is no limit.
    int64_t max_requests = 0;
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
    // Nothing: the descriptor decides. RESPONSE or ASSERTIONS: a stricter policy than that
    // of the descriptor.
    std::optional<SignaturePolicy> verification_signature_policy;
    // The paths of the settings that the options or the file gave. The start uses this list
    // to refuse a setting for the other role.
    std::vector<std::string> given_settings;
};

// Reads the settings from the command line options (without the name of the program) and
// from the file of --settings. An option overrides the file. Throws StartError for an
// option or a field that is not known, a value of a wrong type, and a value out of range.
Settings read_settings(const std::vector<std::string> &options);

// The settings of the metadata mode: the same parser. Throws StartError for a setting that
// the mode does not use (metadata_mode_uses_setting), also the descriptor and the keys.
Settings read_metadata_settings(const std::vector<std::string> &options);

// True if the keyless metadata mode uses the setting at `path`: the limits,
// process.max_requests, the metadata settings and the profile. The mode has no local entity,
// so it has no descriptor, key, checks, signature, response or decryption setting.
bool metadata_mode_uses_setting(const std::string &path);

// The options of the help of the commands with settings: --settings, and one entry for each
// setting. With `metadata_mode`, only the settings of metadata_mode_uses_setting.
std::string settings_help_text(bool metadata_mode);

// The JSON Schema of the settings file: the bytes of settings.schema.json.
std::string settings_schema_text();
