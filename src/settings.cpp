#include "settings.hpp"

#include <cstdint>
#include <filesystem>
#include <map>

#include "embedded.hpp"
#include "files.hpp"
#include "limits.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
#include "json/settings_file.hpp"

const std::vector<SettingDefinition> &setting_definitions() {
    static const std::vector<SettingDefinition> definitions = {
        {"descriptor",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The descriptor of the local entity: a JSON file of descriptor.schema.json "
         "(saml-glovebox schema descriptor). A relative path in it is relative to its directory. "
         "Necessary."},
        {"active_keys",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The directory of the private keys of the certificates of the descriptor. Each file "
         "is spki-sha256-HASH.pem with one PEM private key with no password; HASH is the "
         "SHA-256 of the DER SubjectPublicKeyInfo of its public key, as 64 lowercase "
         "hexadecimal digits. One key at least. Necessary."},
        {"retired_keys",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The directory of the private keys that only decrypt, with the files of "
         "active_keys. No certificate of the descriptor has them, and no one is an active "
         "key."},
        {"profile",
         SettingType::PROFILE,
         "",
         0,
         0,
         {},
         "The interoperability profile of each peer: `web_sso` (default), `saml2int` or "
         "`eidas`. The value is an object with an optional `default` profile and an exact "
         "peer map: {\"default\": {\"name\": \"saml2int\"}, \"peers\": {\"https://idp.example.org/"
         "metadata\": {\"name\": \"web_sso\"}}}. The caller never selects a profile. A profile "
         "that the process cannot enforce refuses the start. The setting is only in the "
         "settings file; it has no command line option."},
        {"limits.request_ms",
         SettingType::INTEGER,
         std::to_string(DEFAULT_REQUEST_MS),
         MIN_REQUEST_MS,
         MAX_REQUEST_MS,
         {},
         "The time limit for one request, in milliseconds."},
        {"limits.elements",
         SettingType::INTEGER,
         std::to_string(DEFAULT_ELEMENTS),
         100,
         100000,
         {},
         "The elements of one message, with decrypted data."},
        {"limits.attributes",
         SettingType::INTEGER,
         std::to_string(DEFAULT_ATTRIBUTES),
         100,
         100000,
         {},
         "The attributes of one message, with decrypted data."},
        {"limits.namespaces",
         SettingType::INTEGER,
         std::to_string(DEFAULT_NAMESPACES),
         8,
         256,
         {},
         "The namespace declarations in scope for one element."},
        {"limits.namespace_uri_bytes",
         SettingType::INTEGER,
         std::to_string(DEFAULT_NAMESPACE_URI_BYTES),
         64,
         65536,
         {},
         "The bytes of one namespace URI."},
        {"limits.namespace_prefix_bytes",
         SettingType::INTEGER,
         std::to_string(DEFAULT_NAMESPACE_PREFIX_BYTES),
         8,
         1024,
         {},
         "The bytes of one namespace prefix."},
        {"limits.inclusive_prefixes",
         SettingType::INTEGER,
         std::to_string(DEFAULT_INCLUSIVE_PREFIXES),
         0,
         1024,
         {},
         "The prefixes in the PrefixList of one signature method or transform."},
        {"limits.signatures",
         SettingType::INTEGER,
         std::to_string(DEFAULT_SIGNATURES),
         1,
         1024,
         {},
         "The signatures and the encrypted elements of one message, together."},
        {"limits.nested_levels",
         SettingType::INTEGER,
         std::to_string(DEFAULT_NESTED_LEVELS),
         1,
         16,
         {},
         "The levels of signed elements in signed elements, and of encrypted elements in encrypted "
         "elements."},
        {"limits.encrypted_in_child",
         SettingType::INTEGER,
         std::to_string(DEFAULT_ENCRYPTED_IN_CHILD),
         1,
         64,
         {},
         "The encrypted elements in one child of the root of a message."},
        {"limits.certificates",
         SettingType::INTEGER,
         std::to_string(DEFAULT_CERTIFICATES),
         1,
         32,
         {},
         "The signing certificates that the process uses from the metadata file of one peer."},
        {"process.max_requests",
         SettingType::INTEGER,
         "0",
         0,
         1000000,
         {},
         "The requests after which the process stops with the status 0, after it writes the "
         "last response. A bound for memory that grows. 0 is no limit."},
        {"metadata.dir",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The directory with the metadata files of the peers. Default: "
         "saml-glovebox-UID/metadata in the temporary directory of the system."},
        {"metadata.max_age_seconds",
         SettingType::INTEGER,
         "3600",
         0,
         31536000,
         {},
         "The maximum age of a metadata file of a peer, in seconds. 0 is no limit."},
        {"metadata.require_valid_until",
         SettingType::BOOLEAN,
         "false",
         0,
         0,
         {},
         "If true, a metadata file of a peer must have validUntil: a caller that extends the "
         "age of a file when its source is down then has a hard limit. Default: false."},
        {"metadata.trust",
         SettingType::CHOICE,
         "",
         0,
         0,
         {"signed", "source"},
         "How the process trusts the metadata of peers. signed: a metadata file must have a "
         "signature of one of the metadata.trust_certificate certificates. source: the "
         "caller's source is trusted and no signature is examined; no trust certificate may "
         "be set. Without this setting, certificates mean signed; with none the process "
         "refuses to start."},
        {"metadata.trust_certificate",
         SettingType::PATH_LIST,
         "",
         0,
         0,
         {},
         "A certificate (PEM) that signs the metadata of peers. With one or more, the "
         "default trust mode is signed and a metadata file must have a signature of one of "
         "them. With metadata.trust=source no certificate may be set."},
        {"checks.clock_skew_seconds",
         SettingType::INTEGER,
         "60",
         0,
         600,
         {},
         "The difference between the clock of a peer and the clock of the process that is "
         "permitted in a time check, in seconds."},
        {"checks.max_message_age_seconds",
         SettingType::INTEGER,
         "300",
         60,
         86400,
         {},
         "The maximum age of the IssueInstant of an incoming message, in seconds, plus the "
         "clock skew. An older message is refused: a signed message in a URL or a log cannot "
         "be sent again later."},
        {"checks.allow_unsolicited",
         SettingType::BOOLEAN,
         "false",
         0,
         0,
         {},
         "If true, response.verify accepts the mode unsolicited of require: a response with "
         "no InResponseTo, a login that the identity provider starts. Default: false."},
        {"checks.enforce_audience",
         SettingType::BOOLEAN,
         "true",
         0,
         0,
         {},
         "If true, an assertion must have an audience restriction with the local entity. "
         "Default: true. Turning it off is an explicit compatibility decision."},
        {"checks.enforce_destination_when_signed",
         SettingType::BOOLEAN,
         "true",
         0,
         0,
         {},
         "If true, a signed message must have a Destination. Default: true. Turning it off "
         "is an explicit compatibility decision."},
        {"checks.enforce_authn_statement",
         SettingType::BOOLEAN,
         "true",
         0,
         0,
         {},
         "If true, a response with the status success must have an authentication statement. "
         "Default: true. Turning it off is an explicit compatibility decision."},
        {"verification.signature_policy",
         SettingType::CHOICE,
         "",
         0,
         0,
         {"response", "assertions"},
         "A local minimum for incoming signatures, stricter than the descriptor: the response "
         "must have a signature, or each assertion must have one. Default: the descriptor "
         "policy (the response or each assertion)."},
        {"signature.rsa_padding",
         SettingType::CHOICE,
         "pkcs1",
         0,
         0,
         {"pkcs1", "pss"},
         "The padding of an RSA signature that the process makes. pkcs1: RSASSA-PKCS1-v1_5, "
         "the form that most peers expect. pss: RSASSA-PSS with MGF1 and a salt length that is "
         "the length of the digest, as the eIDAS cryptographic profile requires; pss needs an "
         "RSA signing key of 3072 bits at least, and the start fails otherwise. An elliptic "
         "curve key always makes ECDSA signatures, with either value. Default: pkcs1."},
        {"response.signing",
         SettingType::CHOICE,
         "both",
         0,
         0,
         {"both", "assertions"},
         "What the process signs in a response that it builds: each assertion, or each "
         "assertion and the response. A response with no assertion (a non-success response) "
         "is signed at the root with each setting. `response` alone is not permitted: the SAML "
         "Web SSO profile requires each assertion in an HTTP-POST response to be signed. "
         "Default: both."},
        {"response.encryption",
         SettingType::CHOICE,
         "if_supported",
         0,
         0,
         {"required", "if_supported", "never"},
         "If the process encrypts the assertions of a response that it builds. required: "
         "refuse the response if the metadata of the service provider has no encryption "
         "certificate. if_supported: leave the assertions unencrypted in that case and report "
         "encrypted=false in the result. never: never encrypt."},
        {"response.encryption_algorithm",
         SettingType::CHOICE,
         "aes256-gcm",
         0,
         0,
         {"aes256-gcm", "aes128-gcm", "aes256-cbc", "aes128-cbc"},
         "The algorithm that encrypts an assertion."},
        {"response.key_transport",
         SettingType::CHOICE,
         "rsa-oaep-mgf1p",
         0,
         0,
         {"rsa-oaep-mgf1p", "rsa-oaep-sha256", "ecdh-es"},
         "How the process encrypts the random key of each encrypted assertion. "
         "rsa-oaep-mgf1p: RSA-OAEP with MGF1 and SHA-1, the form that most service "
         "providers read. rsa-oaep-sha256: xmlenc11#rsa-oaep with SHA-256 and MGF1-SHA256, "
         "as the eIDAS cryptographic profile requires; the encryption certificate of the "
         "service provider must have an RSA key of 3072 bits at least. ecdh-es: ECDH-ES "
         "with ConcatKDF-SHA256 and an AES key wrap for an elliptic curve certificate of "
         "256 bits at least. Both eIDAS forms, rsa-oaep-sha256 and ecdh-es, require AES-GCM "
         "content encryption; the start fails with another algorithm. Default: "
         "rsa-oaep-mgf1p."},
        {"self_metadata.valid_for_seconds",
         SettingType::INTEGER,
         "",
         3600,
         31622400,
         {},
         "The period of the metadata that metadata.sign gives: its validUntil is the time of "
         "the call and this period, and not after the end of a certificate of the descriptor. "
         "No default: with no value, the process does not have the method metadata.sign."},
        {"decryption.signed_only",
         SettingType::BOOLEAN,
         "false",
         0,
         0,
         {},
         "If true, the process decrypts only an element that a verified signature covers. "
         "Default: false."},
    };
    return definitions;
}

// The values that were given for settings: the path of a setting, and its values as text.
// A setting that is not a list has one value.
using GivenValues = std::map<std::string, std::vector<std::string>>;

// The name of the command line option of a setting: "--limits-request-ms" for
// "limits.request_ms".
static std::string option_name(const std::string &path) {
    std::string name = "--";
    for (char character : path) {
        if (character == '.' || character == '_') {
            name += '-';
        } else {
            name += character;
        }
    }
    return name;
}

// Checks one value of a setting. `source` names the option or the field in the error.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static void check_value(const SettingDefinition &definition, const std::string &value,
                        const std::string &source) {
    if (definition.type == SettingType::INTEGER) {
        bool digits = !value.empty() && value.size() <= 9 &&
                      value.find_first_not_of("0123456789") == std::string::npos;
        if (!digits) {
            throw StartError{source + " must be a whole number"};
        }
        int64_t number = std::stol(value);
        if (number < definition.minimum || number > definition.maximum) {
            throw StartError{source + " must be from " + std::to_string(definition.minimum) +
                             " to " + std::to_string(definition.maximum)};
        }
    } else if (definition.type == SettingType::BOOLEAN) {
        if (value != "true" && value != "false") {
            throw StartError{source + " must be true or false"};
        }
    } else if (definition.type == SettingType::PROFILE) {
        throw StartError{source + " is only in the settings file"};
    } else if (definition.type == SettingType::CHOICE) {
        bool known = false;
        std::string all;
        for (const std::string &choice : definition.choices) {
            if (value == choice) {
                known = true;
            }
            if (!all.empty()) {
                all += ", ";
            }
            all += choice;
        }
        if (!known) {
            throw StartError{source + " must be one of: " + all};
        }
    } else if (value.empty()) {
        throw StartError{source + " must not be empty"};
    }
}

// True if `name` is --settings or the option of a setting.
static bool is_settings_option(const std::string &name) {
    if (name == "--settings") {
        return true;
    }
    for (const SettingDefinition &definition : setting_definitions()) {
        if (option_name(definition.path) == name) {
            return true;
        }
    }
    return false;
}

// Reads the options of the command line into `given`. Returns the path of the settings
// file, or "" if the command line has no --settings.
static std::filesystem::path read_options(const std::vector<std::string> &options,
                                          GivenValues &given) {
    std::filesystem::path settings_file;
    for (size_t i = 0; i < options.size(); i = i + 2) {
        const std::string &name = options[i];
        if (!is_settings_option(name)) {
            throw StartError{"the option is not known: " + name};
        }
        if (i + 1 >= options.size()) {
            throw StartError{"the option has no value: " + name};
        }
        const std::string &value = options[i + 1];

        if (name == "--settings") {
            if (value.empty()) {
                throw StartError{"--settings must not be empty"};
            }
            if (!settings_file.empty()) {
                throw StartError{"the option is given two times: --settings"};
            }
            settings_file = value;
            continue;
        }
        for (const SettingDefinition &definition : setting_definitions()) {
            if (option_name(definition.path) != name) {
                continue;
            }
            if (definition.type == SettingType::PROFILE) {
                throw StartError{"the setting is only in the settings file: " + name};
            }
            check_value(definition, value, name);
            if (definition.type != SettingType::PATH_LIST && given.count(definition.path) > 0) {
                throw StartError{"the option is given two times: " + name};
            }
            given[definition.path].push_back(value);
        }
    }
    return settings_file;
}

// A path of the settings file. A relative path is relative to the directory of the file.
static std::filesystem::path file_path(const std::string &value,
                                       const std::filesystem::path &directory) {
    std::filesystem::path path = value;
    if (path.is_absolute()) {
        return path;
    }
    return directory / path;
}

// Reads the settings file into `given` and the profile setting into `profile`. Each value
// of the file has the checks of the value of an option, and a relative path is relative
// to the directory of the file.
static void read_settings_file(const std::filesystem::path &path, GivenValues &given,
                               profiles::Selection &profile, bool &has_profile) {
    std::string bytes = read_file(path, MAX_SETTINGS_BYTES, "the settings file");
    json::SettingsFile file = json::read_settings_file(bytes, path.string());
    std::filesystem::path directory = directory_of(path);
    for (const std::pair<std::string, std::vector<std::string>> &setting : file.values) {
        for (const SettingDefinition &definition : setting_definitions()) {
            if (definition.path != setting.first) {
                continue;
            }
            std::string source = "the field " + definition.path + " of the settings file";
            std::vector<std::string> values = setting.second;
            for (std::string &text : values) {
                check_value(definition, text, source);
                if (definition.type == SettingType::PATH ||
                    definition.type == SettingType::PATH_LIST) {
                    text = file_path(text, directory).string();
                }
            }
            given[definition.path] = values;
        }
    }
    if (file.profile.has_value()) {
        profile = file.profile.value();
        has_profile = true;
    }
}

// Refuses a profile that this version does not enforce. A profile is never a silent no-op.
static void check_profile_implemented(profiles::Profile profile, const std::string &source) {
    if (!profiles::is_implemented(profile)) {
        throw StartError{"the profile " + std::string(profiles::name(profile)) +
                         " is not implemented in this version: " + source};
    }
}

static void check_profile_selection(const profiles::Selection &selection) {
    check_profile_implemented(selection.default_profile, "profile.default");
    for (const auto &[entity_id, profile] : selection.peers) {
        check_profile_implemented(profile, "profile.peers." + entity_id);
    }
}

// The one value of a setting: from the options, or from the file, or the default.
static std::string value_of(const std::string &path, const GivenValues &options,
                            const GivenValues &file) {
    if (options.count(path) > 0) {
        return options.at(path)[0];
    }
    if (file.count(path) > 0) {
        return file.at(path)[0];
    }
    for (const SettingDefinition &definition : setting_definitions()) {
        if (definition.path == path) {
            return definition.default_value;
        }
    }
    return "";
}

// The values of a list setting. The values of the options replace those of the file.
static std::vector<std::string> list_of(const std::string &path, const GivenValues &options,
                                        const GivenValues &file) {
    if (options.count(path) > 0) {
        return options.at(path);
    }
    if (file.count(path) > 0) {
        return file.at(path);
    }
    return {};
}

static Settings read_settings_impl(const std::vector<std::string> &options, bool require_entity) {
    GivenValues from_options;
    GivenValues from_file;
    profiles::Selection from_profile;
    bool has_profile = false;
    std::filesystem::path settings_file = read_options(options, from_options);
    if (!settings_file.empty()) {
        read_settings_file(settings_file, from_file, from_profile, has_profile);
    }

    Settings settings = {
        .descriptor = value_of("descriptor", from_options, from_file),
        .active_keys = value_of("active_keys", from_options, from_file),
        .retired_keys = value_of("retired_keys", from_options, from_file),
        .request_ms = std::stol(value_of("limits.request_ms", from_options, from_file)),
    };
    settings.limits.elements = std::stol(value_of("limits.elements", from_options, from_file));
    settings.limits.attributes = std::stol(value_of("limits.attributes", from_options, from_file));
    settings.limits.namespaces = std::stol(value_of("limits.namespaces", from_options, from_file));
    settings.limits.namespace_uri_bytes =
        std::stol(value_of("limits.namespace_uri_bytes", from_options, from_file));
    settings.limits.namespace_prefix_bytes =
        std::stol(value_of("limits.namespace_prefix_bytes", from_options, from_file));
    settings.limits.inclusive_prefixes =
        std::stol(value_of("limits.inclusive_prefixes", from_options, from_file));
    settings.limits.signatures = std::stol(value_of("limits.signatures", from_options, from_file));
    settings.limits.nested_levels =
        std::stol(value_of("limits.nested_levels", from_options, from_file));
    settings.limits.encrypted_in_child =
        std::stol(value_of("limits.encrypted_in_child", from_options, from_file));
    settings.limits.certificates =
        std::stol(value_of("limits.certificates", from_options, from_file));
    settings.max_requests = std::stol(value_of("process.max_requests", from_options, from_file));
    settings.metadata_dir = value_of("metadata.dir", from_options, from_file);
    settings.metadata_max_age_seconds =
        std::stol(value_of("metadata.max_age_seconds", from_options, from_file));
    settings.metadata_require_valid_until =
        value_of("metadata.require_valid_until", from_options, from_file) == "true";

    settings.metadata_trust_certificates =
        list_of("metadata.trust_certificate", from_options, from_file);
    // The setting and the certificates must name one trust decision, not two. No setting
    // with certificates means signed; no setting and no certificate is an error, so a
    // forgotten configuration cannot silently trust the source.
    const std::string trust_word = value_of("metadata.trust", from_options, from_file);
    std::optional<MetadataTrust> trust_setting;
    if (!trust_word.empty()) {
        trust_setting = metadata_trust_from_text(trust_word);
        if (!trust_setting.has_value()) {
            throw StartError{"the setting metadata.trust is not known: " + trust_word};
        }
    }
    settings.clock_skew_seconds =
        std::stol(value_of("checks.clock_skew_seconds", from_options, from_file));
    settings.max_message_age_seconds =
        std::stol(value_of("checks.max_message_age_seconds", from_options, from_file));
    settings.allow_unsolicited =
        value_of("checks.allow_unsolicited", from_options, from_file) == "true";
    settings.enforce_audience =
        value_of("checks.enforce_audience", from_options, from_file) == "true";
    settings.enforce_destination_when_signed =
        value_of("checks.enforce_destination_when_signed", from_options, from_file) == "true";
    settings.enforce_authn_statement =
        value_of("checks.enforce_authn_statement", from_options, from_file) == "true";
    std::string signature_policy =
        value_of("verification.signature_policy", from_options, from_file);
    if (!signature_policy.empty()) {
        settings.verification_signature_policy =
            verification_signature_policy_from_text(signature_policy);
        if (!settings.verification_signature_policy.has_value()) {
            throw StartError{"the setting verification.signature_policy is not known: " +
                             signature_policy};
        }
    }
    // The reader of the settings accepted only the words of each list. A word that a
    // function below does not know is a mistake in that function.
    std::optional<ResponseSign> response_signing =
        response_signing_from_text(value_of("response.signing", from_options, from_file));
    std::optional<EncryptAssertions> response_encryption =
        response_encryption_from_text(value_of("response.encryption", from_options, from_file));
    std::optional<DataEncryption> encryption_algorithm = encryption_algorithm_from_text(
        value_of("response.encryption_algorithm", from_options, from_file));
    if (!response_signing.has_value() || !response_encryption.has_value() ||
        !encryption_algorithm.has_value()) {
        throw StartError{"a response setting has a word that the process does not know"};
    }
    settings.response_signing = response_signing.value();
    settings.response_encryption = response_encryption.value();
    settings.response_encryption_algorithm = encryption_algorithm.value();
    std::optional<KeyTransportAlgorithm> key_transport =
        key_transport_from_text(value_of("response.key_transport", from_options, from_file));
    if (!key_transport.has_value()) {
        throw StartError{"a response setting has a word that the process does not know"};
    }
    settings.response_key_transport = key_transport.value();
    bool eidas_transport =
        settings.response_key_transport == KeyTransportAlgorithm::RSA_OAEP_SHA256 ||
        settings.response_key_transport == KeyTransportAlgorithm::ECDH_ES;
    if (eidas_transport && settings.response_encryption_algorithm != DataEncryption::AES128_GCM &&
        settings.response_encryption_algorithm != DataEncryption::AES256_GCM) {
        throw StartError{"response.key_transport is an eIDAS transport, but "
                         "response.encryption_algorithm is not AES-GCM: the eIDAS profile "
                         "encrypts the content with AES-128-GCM or AES-256-GCM"};
    }
    settings.decrypt_signed_only =
        value_of("decryption.signed_only", from_options, from_file) == "true";
    std::string self_metadata_period =
        value_of("self_metadata.valid_for_seconds", from_options, from_file);
    if (!self_metadata_period.empty()) {
        settings.self_metadata_valid_for_seconds = std::stol(self_metadata_period);
    }
    std::optional<RsaPadding> rsa_padding =
        rsa_padding_from_text(value_of("signature.rsa_padding", from_options, from_file));
    if (!rsa_padding.has_value()) {
        throw StartError{"a signature setting has a word that the process does not know"};
    }
    settings.signature_rsa_padding = rsa_padding.value();

    settings.profile = from_profile;
    check_profile_selection(settings.profile);

    for (const auto &[path, values] : from_options) {
        (void)values;
        settings.given_settings.push_back(path);
    }
    for (const auto &[path, values] : from_file) {
        (void)values;
        if (from_options.count(path) == 0) {
            settings.given_settings.push_back(path);
        }
    }

    if (require_entity && settings.descriptor.empty()) {
        throw StartError{"--descriptor is necessary"};
    }
    if (require_entity && settings.active_keys.empty()) {
        throw StartError{"--active-keys is necessary"};
    }
    if (!require_entity) {
        for (const std::string &path : settings.given_settings) {
            if (path == "descriptor" || path == "active_keys" || path == "retired_keys") {
                throw StartError{"the metadata mode has no descriptor or key option"};
            }
            if (!metadata_mode_uses_setting(path)) {
                throw StartError{"the setting " + path + " is not for the metadata mode"};
            }
        }
    }

    const bool has_trust_certificates = !settings.metadata_trust_certificates.empty();
    if (trust_setting.has_value()) {
        if (trust_setting.value() == MetadataTrust::SIGNED && !has_trust_certificates) {
            throw StartError{"metadata.trust is signed, but no metadata.trust_certificate is set"};
        }
        if (trust_setting.value() == MetadataTrust::SOURCE && has_trust_certificates) {
            throw StartError{"metadata.trust is source, but a metadata.trust_certificate is set"};
        }
        settings.metadata_trust = trust_setting.value();
    } else if (has_trust_certificates) {
        settings.metadata_trust = MetadataTrust::SIGNED;
    } else {
        throw StartError{
            "set metadata.trust to signed or source: there is no metadata.trust_certificate"};
    }
    return settings;
}

Settings read_settings(const std::vector<std::string> &options) {
    return read_settings_impl(options, true);
}

Settings read_metadata_settings(const std::vector<std::string> &options) {
    return read_settings_impl(options, false);
}

bool metadata_mode_uses_setting(const std::string &path) {
    return path == "profile" || path == "process.max_requests" || path.starts_with("limits.") ||
           path.starts_with("metadata.");
}

std::string settings_help_text(bool metadata_mode) {
    std::string text = "  --settings FILE\n"
                       "      A JSON file with settings. An option overrides the file.\n";
    for (const SettingDefinition &definition : setting_definitions()) {
        if (metadata_mode && !metadata_mode_uses_setting(definition.path)) {
            continue;
        }
        if (definition.type == SettingType::PROFILE) {
            text += "  In the settings file: " + definition.path + "\n      " +
                    definition.description + "\n";
            continue;
        }
        std::string value = "VALUE";
        if (definition.type == SettingType::INTEGER) {
            value = "NUMBER";
        } else if (definition.type == SettingType::BOOLEAN) {
            value = "true|false";
        } else if (definition.type == SettingType::PATH) {
            value = "PATH";
        } else if (definition.type == SettingType::PATH_LIST) {
            value = "PATH (can be given more than one time)";
        } else if (definition.type == SettingType::CHOICE) {
            value = "";
            for (const std::string &choice : definition.choices) {
                if (!value.empty()) {
                    value += "|";
                }
                value += choice;
            }
        }
        text += "  " + option_name(definition.path) + " " + value + "\n";
        text += "      " + definition.description;
        if (definition.type == SettingType::INTEGER) {
            text += " From " + std::to_string(definition.minimum) + " to " +
                    std::to_string(definition.maximum) + ".";
        }
        if ((definition.type == SettingType::INTEGER || definition.type == SettingType::BOOLEAN) &&
            !definition.default_value.empty()) {
            text += " Default: " + definition.default_value + ".";
        }
        text += "\n      In the settings file: " + definition.path + "\n";
    }
    return text;
}

std::string settings_schema_text() {
    return std::string(settings_schema_bytes());
}
