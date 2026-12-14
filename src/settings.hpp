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
// The limits that a setting can change. SPECIFICATION.md, section 11.
struct Limits {
    // The defaults are the values that a process uses before it reads a settings file, for
    // example the offline metadata command. A started process replaces them from the table
    // of settings (src/settings.cpp).
    int64_t elements = DEFAULT_ELEMENTS;
    int64_t attributes = DEFAULT_ATTRIBUTES;
    // The namespace declarations in scope for one element.
    int64_t namespaces = DEFAULT_NAMESPACES;
    int64_t namespace_uri_bytes = DEFAULT_NAMESPACE_URI_BYTES;
    int64_t namespace_prefix_bytes = DEFAULT_NAMESPACE_PREFIX_BYTES;
    // The prefixes in one PrefixList.
    int64_t inclusive_prefixes = DEFAULT_INCLUSIVE_PREFIXES;
    // The signatures and the encrypted elements of one message, together.
    int64_t signatures = DEFAULT_SIGNATURES;
    // The levels of signed in signed elements, and of encrypted in encrypted elements.
    int64_t nested_levels = DEFAULT_NESTED_LEVELS;
    // The encrypted elements in one child of the root.
    int64_t encrypted_in_child = DEFAULT_ENCRYPTED_IN_CHILD;
    // The signing certificates that the process uses from one metadata file.
    int64_t certificates = DEFAULT_CERTIFICATES;
};

struct Settings {
    std::string descriptor;
    std::vector<std::string> keys;
    std::vector<std::string> retired_keys;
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
    // The period of the metadata of metadata.self, in seconds. Nothing: the process does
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
};

// Reads the settings from the command line options (without the name of the program) and
// from the file of --settings. An option overrides the file. Throws StartError for an
// option or a field that is not known, a value of a wrong type, and a value out of range.
Settings read_settings(const std::vector<std::string> &options);

// The options of the help of the jsonrpc commands: --settings, and one entry for each
// setting.
std::string settings_help_text();

// The JSON Schema of the settings file: the bytes of settings.schema.json.
std::string settings_schema_text();
