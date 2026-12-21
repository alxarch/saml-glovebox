#include "settings.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <map>
#include <set>

#include "algorithms.hpp"
#include "descriptor_forms.hpp"
#include "embedded.hpp"
#include "files.hpp"
#include "limits.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
#include "json/settings_file.hpp"

// The columns of the table: the modes that use a setting.
static const std::vector<Mode> ENTITY_MODES = {Mode::SP, Mode::IDP};
// The settings of response.verify only: the service provider side.
static const std::vector<Mode> SP_MODES = {Mode::SP};
static const std::vector<Mode> IDP_MODES = {Mode::IDP};
static const std::vector<Mode> ONLINE_MODES = {Mode::SP, Mode::IDP, Mode::PEERS};
// The modes that parse a document with the parser of section 6.3: a message, a metadata file
// or a descriptor of the store. feed reads a feed with its own stream limits.
static const std::vector<Mode> PARSE_MODES = {Mode::SP, Mode::IDP, Mode::PEERS, Mode::PUBLISH};
static const std::vector<Mode> ROLE_MODES = {Mode::SP, Mode::IDP, Mode::PEERS, Mode::FEED,
                                             Mode::PUBLISH};
static const std::vector<Mode> FEED_MODES = {Mode::FEED};
static const std::vector<Mode> STORE_MODES = {Mode::FEED, Mode::PUBLISH};
static const std::vector<Mode> PUBLISH_MODES = {Mode::PUBLISH};

// The words of each signature algorithm of the process.
static std::vector<std::string> signature_algorithm_words() {
    std::vector<std::string> words;
    for (SignatureMethod method : ALL_SIGNATURE_METHODS) {
        words.emplace_back(signature_method_word(method));
    }
    return words;
}

// The words of each digest algorithm of the process.
static std::vector<std::string> digest_algorithm_words() {
    std::vector<std::string> words;
    for (DigestMethod method : ALL_DIGEST_METHODS) {
        words.emplace_back(digest_method_word(method));
    }
    return words;
}

const std::vector<SettingDefinition> &setting_definitions() {
    static const std::vector<SettingDefinition> definitions = {
        {"descriptor",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The descriptor of the local entity: a JSON file of descriptor.schema.json "
         "(saml-glovebox schema descriptor). A relative path in it is relative to its directory, "
         "or "
         "to the folder of --certificates-dir. Necessary.",
         ENTITY_MODES},
        {"certificates_dir",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The folder of the certificate files that the descriptor names. A relative path of a "
         "certificate is relative to it, and each file must be beneath it. Default: the "
         "directory of the descriptor.",
         ENTITY_MODES},
        {"active_key",
         SettingType::PATH_LIST,
         "",
         0,
         0,
         {},
         "The file of a private key of a certificate of the descriptor: one PEM private key "
         "with no password. One key at least. Necessary.",
         ENTITY_MODES},
        {"retired_key",
         SettingType::HASHED_PATH_LIST,
         "",
         0,
         0,
         {},
         "A private key that only decrypts: the SHA-256 of the DER SubjectPublicKeyInfo of its "
         "public key as 64 hexadecimal digits, a colon, and its file with the rules of "
         "active_key. The process refuses a file with a different key. No certificate of the "
         "descriptor has the key, and it is not an active key.",
         ENTITY_MODES},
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
         "settings file; it has no command line option.",
         ONLINE_MODES},
        {"restrictions",
         SettingType::RESTRICTIONS,
         "",
         0,
         0,
         {},
         "The algorithms that the incoming messages of each peer can have, in addition to the "
         "rules of its profile: {\"default\": {\"signature_algorithms\": [\"rsa-sha256\"], "
         "\"digest_algorithms\": [\"sha256\"], \"encryption_algorithms\": [\"aes256-gcm\"], "
         "\"key_transport_algorithms\": [\"rsa-oaep-mgf1p\"]}, \"peers\": "
         "{\"https://idp.example.org/metadata\": {}}}. Each list is optional, and an absent list "
         "does not restrict. An entry of the exact peer map replaces all of the default. A "
         "restriction never permits an algorithm that the process or the profile refuses. A "
         "list that permits nothing refuses the start. The caller never selects a "
         "restriction. The setting is only in the settings file; it has no command line "
         "option.",
         ENTITY_MODES},
        {"limits.elements",
         SettingType::INTEGER,
         std::to_string(DEFAULT_ELEMENTS),
         100,
         100000,
         {},
         "The elements of one message, with decrypted data.",
         PARSE_MODES},
        {"limits.attributes",
         SettingType::INTEGER,
         std::to_string(DEFAULT_ATTRIBUTES),
         100,
         100000,
         {},
         "The attributes of one message, with decrypted data.",
         PARSE_MODES},
        {"limits.namespaces",
         SettingType::INTEGER,
         std::to_string(DEFAULT_NAMESPACES),
         8,
         256,
         {},
         "The namespace declarations in scope for one element.",
         PARSE_MODES},
        {"limits.namespace_uri_bytes",
         SettingType::INTEGER,
         std::to_string(DEFAULT_NAMESPACE_URI_BYTES),
         64,
         65536,
         {},
         "The bytes of one namespace URI.",
         ROLE_MODES},
        {"limits.namespace_prefix_bytes",
         SettingType::INTEGER,
         std::to_string(DEFAULT_NAMESPACE_PREFIX_BYTES),
         8,
         1024,
         {},
         "The bytes of one namespace prefix.",
         ROLE_MODES},
        {"limits.inclusive_prefixes",
         SettingType::INTEGER,
         std::to_string(DEFAULT_INCLUSIVE_PREFIXES),
         0,
         1024,
         {},
         "The prefixes in the PrefixList of one signature method or transform.",
         ROLE_MODES},
        {"limits.signatures",
         SettingType::INTEGER,
         std::to_string(DEFAULT_SIGNATURES),
         1,
         1024,
         {},
         "The signatures and the encrypted elements of one message, together.",
         ENTITY_MODES},
        {"limits.nested_levels",
         SettingType::INTEGER,
         std::to_string(DEFAULT_NESTED_LEVELS),
         1,
         16,
         {},
         "The levels of signed elements in signed elements, and of encrypted elements in encrypted "
         "elements.",
         ENTITY_MODES},
        {"limits.encrypted_in_child",
         SettingType::INTEGER,
         std::to_string(DEFAULT_ENCRYPTED_IN_CHILD),
         1,
         64,
         {},
         "The encrypted elements in one child of the root of a message.",
         ENTITY_MODES},
        {"limits.certificates",
         SettingType::INTEGER,
         std::to_string(DEFAULT_CERTIFICATES),
         1,
         32,
         {},
         "The certificates that the process uses from the metadata file of one peer, for each "
         "use: signing and encryption.",
         ONLINE_MODES},
        {"process.max_requests",
         SettingType::INTEGER,
         "0",
         0,
         1000000,
         {},
         "The requests after which the process stops with the status 0, after it writes the "
         "last response. A bound for memory that grows. 0 is no limit.",
         ROLE_MODES},
        {"sandbox",
         SettingType::CHOICE,
         "full",
         0,
         0,
         {"full", "syscalls", "off"},
         "The restrictions that the process puts on itself before it reads the settings file, "
         "the descriptor and the keys, and again before the first request. full: a seccomp "
         "filter (no socket, no new process, and only the system calls of the mode) and "
         "Landlock (only the files that the options name, and after the start only the files "
         "beneath the folders of the mode). syscalls: the seccomp filter only, for a kernel "
         "with no Landlock. off: no restriction. The process does not start if the kernel "
         "refuses a restriction of the value.",
         ROLE_MODES},
        {"metadata.dir",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The folder with the metadata files of the peers. It is necessary and has no "
         "default. Only the user of the process must be able to write to it.",
         ONLINE_MODES},
        {"metadata.max_age_seconds",
         SettingType::INTEGER,
         "3600",
         0,
         31536000,
         {},
         "The maximum age of a metadata file of a peer, in seconds. 0 is no limit.",
         ONLINE_MODES},
        {"metadata.require_valid_until",
         SettingType::BOOLEAN,
         "false",
         0,
         0,
         {},
         "If true, a metadata file of a peer must have validUntil: a caller that extends the "
         "age of a file when its source is down then has a hard limit. Default: false.",
         ONLINE_MODES},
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
         "refuses to start.",
         ONLINE_MODES},
        {"metadata.trust_certificate",
         SettingType::PATH_LIST,
         "",
         0,
         0,
         {},
         "A certificate (PEM) that signs the metadata of peers. With one or more, the "
         "default trust mode is signed and a metadata file must have a signature of one of "
         "them. With metadata.trust=source no certificate may be set.",
         ONLINE_MODES},
        {"metadata.signature_algorithms", SettingType::CHOICE_LIST, "", 0, 0,
         signature_algorithm_words(),
         "A signature algorithm that the signature of a metadata file of a peer can have. "
         "Only with metadata.trust=signed. Default: each signature algorithm of the process; "
         "for a peer with the profile saml2int or eidas, none with SHA-1 or SHA-224.",
         ONLINE_MODES},
        {"metadata.digest_algorithms", SettingType::CHOICE_LIST, "", 0, 0, digest_algorithm_words(),
         "A digest algorithm that the signature of a metadata file of a peer can have. Only "
         "with metadata.trust=signed. Default: each digest algorithm of the process; for a "
         "peer with the profile saml2int or eidas, not SHA-1 and not SHA-224.",
         ONLINE_MODES},
        {"feed.sources",
         SettingType::SOURCES,
         "",
         0,
         0,
         {},
         "The feed sources of the feed mode, by exact URL: {\"https://fed.example.org/feed.xml\": "
         "{\"mode\": \"signature\", \"certificates\": [{\"sha256\": \"3F:9A:...\", \"path\": "
         "\"feed.pem\"}], \"require_valid_until\": true}}. `signature` pins 1 to 16 "
         "certificates. Each one has its SHA-256 fingerprint (64 hexadecimal digits, or 32 pairs "
         "with colons) and the path of its PEM file beneath the folder of "
         "--feed-certificates-dir. The root of a feed must have a signature of one of them; "
         "`configured` "
         "({\"mode\": \"configured\", \"require_valid_until\": false}) is the trust of the "
         "operator, and no signature is read. feed.verify names a source by its URL, and a "
         "request has no trust data. One source at least. The setting is only in the settings "
         "file; it has no command line option.",
         FEED_MODES},
        {"feed.certificates_dir",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The folder of the pinned certificate files of feed.sources. The process reads only "
         "the files that the sources name, and each one must be beneath the folder. Necessary "
         "if a source has the mode signature.",
         FEED_MODES},
        {"feed.input_dir",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The folder of the feed bodies. feed.verify reads only a file beneath it, by a "
         "relative name. Necessary.",
         FEED_MODES},
        {"store.dir",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The folder of the content-addressed store: feed.verify writes the feed bundles and "
         "descriptor.sign reads them and writes the signature bundles. The folder must exist, "
         "and other users must not be able to write to it. Necessary.",
         STORE_MODES},
        {"publisher.key",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The private key (PEM, no password) of the publisher. Necessary.",
         PUBLISH_MODES},
        {"publisher.certificate",
         SettingType::PATH,
         "",
         0,
         0,
         {},
         "The certificate of the publisher key, in ds:KeyInfo of each signed descriptor. "
         "Necessary.",
         PUBLISH_MODES},
        {"publish.max_validity_seconds",
         SettingType::INTEGER,
         "",
         3600,
         31622400,
         {},
         "The longest validity of a signed descriptor, in seconds: its validUntil is at most "
         "the `now` of the request and this period, and not after the end of the publisher "
         "certificate or the validUntil of the descriptor in the store. Necessary.",
         PUBLISH_MODES},
        {"mdrpi.publisher",
         SettingType::TEXT,
         "",
         0,
         0,
         {},
         "The publisher of the mdrpi:PublicationInfo that descriptor.sign adds to each "
         "descriptor, at most 1024 bytes. With it, each request gives the publication_id and "
         "the creation_instant of the release. No default: with no value, descriptor.sign "
         "adds no publication and a request has neither member.",
         PUBLISH_MODES},
        {"assets_base_url",
         SettingType::TEXT,
         "",
         0,
         0,
         {},
         "The http or https URL, ending with /, that is the start of each changed logo URL: "
         "descriptor.sign changes each mdui:Logo with a path to this URL and the logo path. "
         "At most 1024 bytes. No default: with no value, no logo changes.",
         PUBLISH_MODES},
        {"checks.clock_skew_seconds",
         SettingType::INTEGER,
         "60",
         0,
         600,
         {},
         "The difference between the clock of a peer and the clock of the process that is "
         "permitted in a time check, in seconds.",
         ENTITY_MODES},
        {"checks.max_message_age_seconds",
         SettingType::INTEGER,
         "300",
         60,
         86400,
         {},
         "The maximum age of the IssueInstant of an incoming message, in seconds, plus the "
         "clock skew. An older message is refused: a signed message in a URL or a log cannot "
         "be sent again later.",
         ENTITY_MODES},
        {"checks.allow_unsolicited",
         SettingType::BOOLEAN,
         "false",
         0,
         0,
         {},
         "If true, response.verify accepts the mode unsolicited of require: a response with "
         "no InResponseTo, a login that the identity provider starts. Default: false.",
         SP_MODES},
        {"checks.enforce_audience",
         SettingType::BOOLEAN,
         "true",
         0,
         0,
         {},
         "If true, an assertion must have an audience restriction with the local entity. "
         "Default: true. Turning it off is an explicit compatibility decision.",
         SP_MODES},
        {"checks.enforce_destination_when_signed",
         SettingType::BOOLEAN,
         "true",
         0,
         0,
         {},
         "If true, a signed message must have a Destination. Default: true. Turning it off "
         "is an explicit compatibility decision.",
         ENTITY_MODES},
        {"checks.enforce_authn_statement",
         SettingType::BOOLEAN,
         "true",
         0,
         0,
         {},
         "If true, a response with the status success must have an authentication statement. "
         "Default: true. Turning it off is an explicit compatibility decision.",
         SP_MODES},
        {"verification.signature_policy",
         SettingType::CHOICE,
         "",
         0,
         0,
         {"response", "assertions"},
         "A local minimum for incoming signatures, stricter than the descriptor: the response "
         "must have a signature, or each assertion must have one. Default: the descriptor "
         "policy (the response or each assertion).",
         SP_MODES},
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
         "curve key always makes ECDSA signatures, with either value. Default: pkcs1.",
         ENTITY_MODES},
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
         "Default: both.",
         IDP_MODES},
        {"response.encryption",
         SettingType::CHOICE,
         "if_supported",
         0,
         0,
         {"required", "if_supported", "never"},
         "If the process encrypts the assertions of a response that it builds. required: "
         "refuse the response if the metadata of the service provider has no encryption "
         "certificate. if_supported: leave the assertions unencrypted in that case and report "
         "encrypted=false in the result. never: never encrypt.",
         IDP_MODES},
        {"response.encryption_algorithm",
         SettingType::CHOICE,
         "aes256-gcm",
         0,
         0,
         {"aes256-gcm", "aes128-gcm", "aes256-cbc", "aes128-cbc"},
         "The algorithm that encrypts an assertion.",
         IDP_MODES},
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
         "rsa-oaep-mgf1p.",
         IDP_MODES},
        {"self_metadata.valid_for_seconds",
         SettingType::INTEGER,
         "",
         3600,
         31622400,
         {},
         "The period of the metadata that metadata.sign gives: its validUntil is the time of "
         "the call and this period, and not after the end of a certificate of the descriptor. "
         "No default: with no value, the process does not have the method metadata.sign.",
         ENTITY_MODES},
        {"decryption.signed_only",
         SettingType::BOOLEAN,
         "false",
         0,
         0,
         {},
         "If true, the process decrypts only an element that a verified signature covers. "
         "Default: false.",
         ENTITY_MODES},
    };
    return definitions;
}

bool is_option_only(const SettingDefinition &definition) {
    return definition.type == SettingType::PATH || definition.type == SettingType::PATH_LIST ||
           definition.type == SettingType::HASHED_PATH_LIST || definition.path == "sandbox";
}

bool is_file_object(const SettingDefinition &definition) {
    return definition.type == SettingType::PROFILE ||
           definition.type == SettingType::RESTRICTIONS || definition.type == SettingType::SOURCES;
}

// The value of the option --sandbox. The table of the settings has checked the word.
static SandboxLevel sandbox_level(const std::string &word) {
    if (word == "off") {
        return SandboxLevel::OFF;
    }
    if (word == "syscalls") {
        return SandboxLevel::SYSCALLS;
    }
    return SandboxLevel::FULL;
}

// The values that were given for settings: the path of a setting, and its values as text.
// A setting that is not a list has one value.
using GivenValues = std::map<std::string, std::vector<std::string>>;

// The name of the command line option of a setting: "--process-max-requests" for
// "process.max_requests".
std::string option_name(const std::string &path) {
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

// The words with a comma between them: "signed, source".
static std::string joined(const std::vector<std::string> &words) {
    std::string text;
    for (const std::string &word : words) {
        if (!text.empty()) {
            text += ", ";
        }
        text += word;
    }
    return text;
}

// The retired key of a value SHA256:FILE, or nothing if the value does not have this form. The
// first colon ends the hash, so the path can have colons.
static std::optional<RetiredKeySetting> retired_key_of(const std::string &value) {
    const size_t colon = value.find(':');
    if (colon == std::string::npos || colon + 1 == value.size()) {
        return std::nullopt;
    }
    std::optional<std::string> sha256 = sha256_fingerprint(value.substr(0, colon));
    if (!sha256.has_value()) {
        return std::nullopt;
    }
    return RetiredKeySetting{.sha256 = sha256.value(), .path = value.substr(colon + 1)};
}

// The retired keys of the values of --retired-key. value_problem accepted each value.
static std::vector<RetiredKeySetting> retired_keys_of(const std::vector<std::string> &values) {
    std::vector<RetiredKeySetting> keys;
    for (const std::string &value : values) {
        std::optional<RetiredKeySetting> key = retired_key_of(value);
        if (key.has_value()) {
            keys.push_back(key.value());
        }
    }
    return keys;
}

// True if the option of the setting can be given more than one time.
static bool is_list(const SettingDefinition &definition) {
    return definition.type == SettingType::PATH_LIST ||
           definition.type == SettingType::HASHED_PATH_LIST ||
           definition.type == SettingType::CHOICE_LIST;
}

// What is wrong with a value of a setting, for a message after the name of the option or of
// the field ("must be true or false"). Nothing for a correct value.
static std::optional<std::string> value_problem(const SettingDefinition &definition,
                                                const std::string &value) {
    if (definition.type == SettingType::INTEGER) {
        bool digits = !value.empty() && value.size() <= 9 &&
                      value.find_first_not_of("0123456789") == std::string::npos;
        if (!digits) {
            return "must be a whole number";
        }
        int64_t number = std::stol(value);
        if (number < definition.minimum || number > definition.maximum) {
            return "must be from " + std::to_string(definition.minimum) + " to " +
                   std::to_string(definition.maximum);
        }
    } else if (definition.type == SettingType::BOOLEAN) {
        if (value != "true" && value != "false") {
            return "must be true or false";
        }
    } else if (is_file_object(definition)) {
        return "is only in the settings file";
    } else if (definition.type == SettingType::CHOICE ||
               definition.type == SettingType::CHOICE_LIST) {
        bool known = false;
        for (const std::string &choice : definition.choices) {
            known = known || value == choice;
        }
        if (!known) {
            return "must be one of: " + joined(definition.choices);
        }
    } else if (value.empty()) {
        return "must not be empty";
    } else if (definition.type == SettingType::HASHED_PATH_LIST &&
               !retired_key_of(value).has_value()) {
        return "must be SHA256:FILE, with the SHA-256 of the public key as 64 hexadecimal digits";
    }
    return std::nullopt;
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
            if (is_file_object(definition)) {
                throw StartError{"the setting is only in the settings file: " + name};
            }
            std::optional<std::string> problem = value_problem(definition, value);
            if (problem.has_value()) {
                throw StartError{name + " " + problem.value()};
            }
            if (!is_list(definition) && given.count(definition.path) > 0) {
                throw StartError{"the option is given two times: " + name};
            }
            given[definition.path].push_back(value);
        }
    }
    return settings_file;
}

// The objects of the settings file that have no command line option.
struct FileObjects {
    std::optional<profiles::Selection> profile;
    std::optional<RestrictionSelection> restrictions;
    std::optional<std::map<std::string, FeedSourceSetting>> feed_sources;
};

// Refuses a settings file whose `mode` field is not `mode`: a file is for one mode, so that
// its JSON Schema (settings.schema.json) has one branch for each mode.
static void check_file_mode(const json::SettingsFile &file, Mode mode,
                            const std::filesystem::path &path) {
    std::string expected(mode_text(mode));
    if (!file.mode.has_value()) {
        throw StartError{"the settings file has no field mode; for this command it is \"" +
                         expected + "\": " + path.string()};
    }
    if (file.mode.value() != expected) {
        bool known = false;
        for (Mode other : role_modes()) {
            known = known || file.mode.value() == mode_text(other);
        }
        if (!known) {
            throw StartError{"the field mode of the settings file must be one of sp, idp, "
                             "peers, feed and publish: " +
                             path.string()};
        }
        throw StartError{"the settings file is for the " + file.mode.value() + " mode, not the " +
                         expected + " mode: " + path.string()};
    }
}

// Reads the settings file of `mode` into `given` and its objects into `objects`. Each value
// of the file has the checks of the value of an option. The file names no path: a setting
// that is only an option refuses the start. Returns the SHA-256 of the bytes of the file.
static std::string read_settings_file(const std::filesystem::path &path, Mode mode,
                                      GivenValues &given, FileObjects &objects) {
    std::string bytes = read_file(path, MAX_SETTINGS_BYTES, "the settings file");
    json::SettingsFile file = json::read_settings_file(bytes, path.string());
    check_file_mode(file, mode, path);
    for (const std::pair<std::string, std::vector<std::string>> &setting : file.values) {
        for (const SettingDefinition &definition : setting_definitions()) {
            if (definition.path != setting.first) {
                continue;
            }
            std::string source = "the field " + definition.path + " of the settings file";
            for (const std::string &text : setting.second) {
                std::optional<std::string> problem = value_problem(definition, text);
                if (problem.has_value()) {
                    throw StartError{source + " " + problem.value()};
                }
            }
            given[definition.path] = setting.second;
        }
    }
    objects.profile = file.profile;
    objects.restrictions = file.restrictions;
    objects.feed_sources = file.feed_sources;
    return sha256_hex(bytes);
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

// Refuses restrictions that no message of a peer can obey with the profile of the peer. `who`
// names the peer in the message.
static void check_restrictions_of(const Restrictions &restrictions, profiles::Profile profile,
                                  const std::string &who) {
    std::optional<std::string_view> list = list_that_excludes_profile(restrictions, profile);
    if (list.has_value()) {
        throw StartError{"the list " + std::string(list.value()) + " of the restrictions of " +
                         who + " permits nothing that its profile " +
                         std::string(profiles::name(profile)) + " permits"};
    }
}

// Checks the restrictions of the default and of each peer that a map names. A peer can be in
// one map only: the other map then gives its default.
static void check_restrictions(const RestrictionSelection &restrictions,
                               const profiles::Selection &selection) {
    check_restrictions_of(restrictions.default_restrictions, selection.default_profile,
                          "the default");
    for (const auto &[entity_id, profile] : selection.peers) {
        check_restrictions_of(restrictions_for_peer(restrictions, entity_id), profile,
                              "the peer " + entity_id);
    }
    for (const auto &[entity_id, entry] : restrictions.peers) {
        check_restrictions_of(entry, profiles::for_peer(selection, entity_id),
                              "the peer " + entity_id);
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

// The values that the options and the file gave, and the objects of the file.
struct GivenSettings {
    GivenValues options;
    GivenValues file;
    FileObjects objects;
};

// The one value of a setting that `given` has, or the default.
static std::string value_in(const GivenSettings &given, const std::string &path) {
    return value_of(path, given.options, given.file);
}

// The value of an INTEGER setting of the table. The table check accepted only digits.
static int64_t integer_in(const GivenSettings &given, const std::string &path) {
    return std::stol(value_in(given, path));
}

// The paths of the settings that the options and the file gave, each one time.
static std::vector<std::string> given_paths(const GivenSettings &given) {
    std::vector<std::string> paths;
    for (const auto &[path, values] : given.options) {
        (void)values;
        paths.push_back(path);
    }
    for (const auto &[path, values] : given.file) {
        (void)values;
        if (given.options.count(path) == 0) {
            paths.push_back(path);
        }
    }
    if (given.objects.profile.has_value()) {
        paths.emplace_back("profile");
    }
    if (given.objects.restrictions.has_value()) {
        paths.emplace_back("restrictions");
    }
    if (given.objects.feed_sources.has_value()) {
        paths.emplace_back("feed.sources");
    }
    return paths;
}

// The limits and the process settings.
static void read_limits(const GivenSettings &given, Settings &settings) {
    settings.limits.elements = integer_in(given, "limits.elements");
    settings.limits.attributes = integer_in(given, "limits.attributes");
    settings.limits.namespaces = integer_in(given, "limits.namespaces");
    settings.limits.namespace_uri_bytes = integer_in(given, "limits.namespace_uri_bytes");
    settings.limits.namespace_prefix_bytes = integer_in(given, "limits.namespace_prefix_bytes");
    settings.limits.inclusive_prefixes = integer_in(given, "limits.inclusive_prefixes");
    settings.limits.signatures = integer_in(given, "limits.signatures");
    settings.limits.nested_levels = integer_in(given, "limits.nested_levels");
    settings.limits.encrypted_in_child = integer_in(given, "limits.encrypted_in_child");
    settings.limits.certificates = integer_in(given, "limits.certificates");
    settings.max_requests = integer_in(given, "process.max_requests");
    settings.sandbox = sandbox_level(value_in(given, "sandbox"));
}

// Refuses a list that names an algorithm two times.
static void check_no_duplicate(const std::string &path, const std::vector<std::string> &words) {
    std::set<std::string> seen;
    for (const std::string &word : words) {
        if (!seen.insert(word).second) {
            throw StartError{"the setting " + path + " names the algorithm two times: " + word};
        }
    }
}

// The lists of the algorithms of the signature of a metadata file. The reader of the settings
// accepted only the words of the algorithms.
static void read_metadata_algorithms(const GivenSettings &given, Settings &settings) {
    const std::vector<std::string> signature_words =
        list_of("metadata.signature_algorithms", given.options, given.file);
    const std::vector<std::string> digest_words =
        list_of("metadata.digest_algorithms", given.options, given.file);
    if (signature_words.empty() && digest_words.empty()) {
        return;
    }
    if (settings.metadata_trust == MetadataTrust::SOURCE) {
        throw StartError{"metadata.trust is source, but metadata.signature_algorithms or "
                         "metadata.digest_algorithms is set: no signature is examined"};
    }
    check_no_duplicate("metadata.signature_algorithms", signature_words);
    check_no_duplicate("metadata.digest_algorithms", digest_words);
    std::vector<SignatureMethod> methods;
    for (const std::string &word : signature_words) {
        std::optional<SignatureMethod> method = signature_method_from_word(word);
        if (method.has_value()) {
            methods.push_back(method.value());
        }
    }
    std::vector<DigestMethod> digests;
    for (const std::string &word : digest_words) {
        std::optional<DigestMethod> digest = digest_method_from_word(word);
        if (digest.has_value()) {
            digests.push_back(digest.value());
        }
    }
    if (!methods.empty()) {
        settings.metadata_restrictions.signature_algorithms = methods;
    }
    if (!digests.empty()) {
        settings.metadata_restrictions.digest_algorithms = digests;
    }
}

// Refuses metadata lists that permit no signature for a profile of the settings: no metadata
// file of a peer with the profile could be accepted.
static void check_metadata_algorithms(const Restrictions &restrictions,
                                      const profiles::Selection &selection) {
    std::vector<profiles::Profile> used = {selection.default_profile};
    for (const auto &[entity_id, profile] : selection.peers) {
        (void)entity_id;
        used.push_back(profile);
    }
    for (profiles::Profile profile : used) {
        bool possible = false;
        for (SignatureMethod method : ALL_SIGNATURE_METHODS) {
            for (DigestMethod digest : ALL_DIGEST_METHODS) {
                possible =
                    possible || (restrictions_permit_signature(restrictions, method) &&
                                 restrictions_permit_digest(restrictions, digest) &&
                                 profiles::permits_metadata_signature(profile, method, digest));
            }
        }
        if (!possible) {
            throw StartError{"metadata.signature_algorithms and metadata.digest_algorithms permit "
                             "no signature that the profile " +
                             std::string(profiles::name(profile)) + " permits"};
        }
    }
}

// The metadata settings and the trust decision of the metadata of the peers. The setting and
// the certificates must name one trust decision, not two. No setting with certificates means
// signed; no setting and no certificate is an error, so a forgotten configuration cannot
// silently trust the source.
static void read_metadata(const GivenSettings &given, Settings &settings) {
    settings.metadata_dir = value_in(given, "metadata.dir");
    settings.metadata_max_age_seconds = integer_in(given, "metadata.max_age_seconds");
    settings.metadata_require_valid_until =
        value_in(given, "metadata.require_valid_until") == "true";
    settings.metadata_trust_certificates =
        list_of("metadata.trust_certificate", given.options, given.file);
    const std::string trust_word = value_in(given, "metadata.trust");
    const bool has_trust_certificates = !settings.metadata_trust_certificates.empty();
    if (trust_word.empty()) {
        if (!has_trust_certificates) {
            throw StartError{
                "set metadata.trust to signed or source: there is no metadata.trust_certificate"};
        }
        settings.metadata_trust = MetadataTrust::SIGNED;
        return;
    }
    std::optional<MetadataTrust> trust = metadata_trust_from_text(trust_word);
    if (!trust.has_value()) {
        throw StartError{"the setting metadata.trust is not known: " + trust_word};
    }
    if (trust.value() == MetadataTrust::SIGNED && !has_trust_certificates) {
        throw StartError{"metadata.trust is signed, but no metadata.trust_certificate is set"};
    }
    if (trust.value() == MetadataTrust::SOURCE && has_trust_certificates) {
        throw StartError{"metadata.trust is source, but a metadata.trust_certificate is set"};
    }
    settings.metadata_trust = trust.value();
}

// The checks and the verification settings of a local entity.
static void read_checks(const GivenSettings &given, Settings &settings) {
    settings.clock_skew_seconds = integer_in(given, "checks.clock_skew_seconds");
    settings.max_message_age_seconds = integer_in(given, "checks.max_message_age_seconds");
    settings.allow_unsolicited = value_in(given, "checks.allow_unsolicited") == "true";
    settings.enforce_audience = value_in(given, "checks.enforce_audience") == "true";
    settings.enforce_destination_when_signed =
        value_in(given, "checks.enforce_destination_when_signed") == "true";
    settings.enforce_authn_statement = value_in(given, "checks.enforce_authn_statement") == "true";
    std::string signature_policy = value_in(given, "verification.signature_policy");
    if (!signature_policy.empty()) {
        settings.verification_signature_policy =
            verification_signature_policy_from_text(signature_policy);
        if (!settings.verification_signature_policy.has_value()) {
            throw StartError{"the setting verification.signature_policy is not known: " +
                             signature_policy};
        }
    }
    settings.decrypt_signed_only = value_in(given, "decryption.signed_only") == "true";
    std::string self_metadata_period = value_in(given, "self_metadata.valid_for_seconds");
    if (!self_metadata_period.empty()) {
        settings.self_metadata_valid_for_seconds = std::stol(self_metadata_period);
    }
}

// The settings of the messages that a local entity signs and of the responses that it
// builds. The reader of the settings accepted only the words of each list. A word that a
// function below does not know is a mistake in that function.
static void read_outgoing(const GivenSettings &given, Settings &settings) {
    std::optional<ResponseSign> response_signing =
        response_signing_from_text(value_in(given, "response.signing"));
    std::optional<EncryptAssertions> response_encryption =
        response_encryption_from_text(value_in(given, "response.encryption"));
    std::optional<DataEncryption> encryption_algorithm =
        encryption_algorithm_from_text(value_in(given, "response.encryption_algorithm"));
    std::optional<KeyTransportAlgorithm> key_transport =
        key_transport_from_text(value_in(given, "response.key_transport"));
    std::optional<RsaPadding> rsa_padding =
        rsa_padding_from_text(value_in(given, "signature.rsa_padding"));
    if (!response_signing.has_value() || !response_encryption.has_value() ||
        !encryption_algorithm.has_value() || !key_transport.has_value() ||
        !rsa_padding.has_value()) {
        throw StartError{"a response or signature setting has a word that the process does "
                         "not know"};
    }
    settings.response_signing = response_signing.value();
    settings.response_encryption = response_encryption.value();
    settings.response_encryption_algorithm = encryption_algorithm.value();
    settings.response_key_transport = key_transport.value();
    settings.signature_rsa_padding = rsa_padding.value();
    bool eidas_transport =
        settings.response_key_transport == KeyTransportAlgorithm::RSA_OAEP_SHA256 ||
        settings.response_key_transport == KeyTransportAlgorithm::ECDH_ES;
    if (eidas_transport && settings.response_encryption_algorithm != DataEncryption::AES128_GCM &&
        settings.response_encryption_algorithm != DataEncryption::AES256_GCM) {
        throw StartError{"response.key_transport is an eIDAS transport, but "
                         "response.encryption_algorithm is not AES-GCM: the eIDAS profile "
                         "encrypts the content with AES-128-GCM or AES-256-GCM"};
    }
}

// The settings of the feed, store and publish modes.
static void read_publication(const GivenSettings &given, Settings &settings) {
    settings.feed_input_dir = value_in(given, "feed.input_dir");
    settings.feed_certificates_dir = value_in(given, "feed.certificates_dir");
    settings.store_dir = value_in(given, "store.dir");
    if (given.objects.feed_sources.has_value()) {
        settings.feed_sources = given.objects.feed_sources.value();
    }
    settings.publisher_key = value_in(given, "publisher.key");
    settings.publisher_certificate = value_in(given, "publisher.certificate");
    std::string validity = value_in(given, "publish.max_validity_seconds");
    if (!validity.empty()) {
        settings.publish_max_validity_seconds = std::stol(validity);
    }
    std::string publisher = value_in(given, "mdrpi.publisher");
    if (!publisher.empty()) {
        if (publisher.size() > 1024) {
            throw StartError{"mdrpi.publisher must have at most 1024 bytes"};
        }
        settings.mdrpi_publisher = publisher;
    }
    std::string base_url = value_in(given, "assets_base_url");
    if (!base_url.empty()) {
        if (base_url.size() > 1024 || !is_http_url(base_url) || !base_url.ends_with("/")) {
            throw StartError{"assets_base_url must be an http or https URL of at most 1024 "
                             "bytes that ends with /"};
        }
        settings.assets_base_url = base_url;
    }
}

// A StartError if a necessary setting of `mode` is missing. The help of the mode names the
// same settings (required_settings_usage).
static void check_required(Mode mode, const Settings &settings) {
    std::string missing;
    if (mode == Mode::SP || mode == Mode::IDP) {
        if (settings.descriptor.empty()) {
            missing = "--descriptor";
        } else if (settings.active_keys.empty()) {
            missing = "--active-key";
        }
    } else if (mode == Mode::FEED) {
        if (settings.feed_sources.empty()) {
            throw StartError{"the feed mode needs one feed source at least: the field "
                             "feed.sources of the settings file"};
        }
        bool pins = false;
        for (const auto &[url, source] : settings.feed_sources) {
            (void)url;
            pins = pins || source.signature;
        }
        if (settings.feed_input_dir.empty()) {
            missing = "--feed-input-dir";
        } else if (settings.store_dir.empty()) {
            missing = "--store-dir";
        } else if (pins && settings.feed_certificates_dir.empty()) {
            throw StartError{"--feed-certificates-dir is necessary: a feed source has the mode "
                             "signature"};
        }
    } else if (mode == Mode::PUBLISH) {
        if (settings.publisher_key.empty()) {
            missing = "--publisher-key";
        } else if (settings.publisher_certificate.empty()) {
            missing = "--publisher-certificate";
        } else if (settings.store_dir.empty()) {
            missing = "--store-dir";
        } else if (settings.publish_max_validity_seconds == 0) {
            missing = "--publish-max-validity-seconds";
        }
    }
    if (!missing.empty()) {
        throw StartError{missing + " is necessary"};
    }
}

// A StartError if a setting of `paths` is not in the column of `mode`.
static void check_mode_settings(Mode mode, const std::vector<std::string> &paths) {
    for (const std::string &path : paths) {
        if (!mode_uses_setting(mode, path)) {
            throw StartError{"the setting " + path + " is not for the " +
                             std::string(mode_text(mode)) + " mode"};
        }
    }
}

StartOptions read_start_options(Mode mode, const std::vector<std::string> &options) {
    GivenSettings given;
    StartOptions start;
    start.settings_file = read_options(options, given.options).string();
    // A setting that the column of the mode does not have is a start error, before any
    // other check: a mode never accepts a setting that does nothing in it.
    check_mode_settings(mode, given_paths(given));
    start.values = given.options;
    start.sandbox = sandbox_level(value_in(given, "sandbox"));
    start.descriptor = value_in(given, "descriptor");
    start.certificates_dir = value_in(given, "certificates_dir");
    start.active_keys = list_of("active_key", given.options, given.file);
    start.retired_keys = retired_keys_of(list_of("retired_key", given.options, given.file));
    start.metadata_dir = value_in(given, "metadata.dir");
    start.metadata_trust_certificates =
        list_of("metadata.trust_certificate", given.options, given.file);
    start.feed_input_dir = value_in(given, "feed.input_dir");
    start.feed_certificates_dir = value_in(given, "feed.certificates_dir");
    start.store_dir = value_in(given, "store.dir");
    start.publisher_key = value_in(given, "publisher.key");
    start.publisher_certificate = value_in(given, "publisher.certificate");
    return start;
}

Settings read_settings(Mode mode, const std::vector<std::string> &options) {
    return read_settings(mode, read_start_options(mode, options));
}

Settings read_settings(Mode mode, const StartOptions &options) {
    GivenSettings given;
    given.options = options.values;
    std::optional<std::string> file_sha256;
    if (!options.settings_file.empty()) {
        file_sha256 = read_settings_file(options.settings_file, mode, given.file, given.objects);
    }
    std::vector<std::string> paths = given_paths(given);
    check_mode_settings(mode, paths);

    Settings settings = {
        .file_sha256 = file_sha256,
        .descriptor = value_in(given, "descriptor"),
        .certificates_dir = options.certificates_dir,
        .active_keys = options.active_keys,
        .retired_keys = options.retired_keys,
    };
    read_limits(given, settings);
    read_checks(given, settings);
    read_outgoing(given, settings);
    read_publication(given, settings);
    if (given.objects.profile.has_value()) {
        settings.profile = given.objects.profile.value();
    }
    check_profile_selection(settings.profile);
    if (given.objects.restrictions.has_value()) {
        settings.restrictions = given.objects.restrictions.value();
        check_restrictions(settings.restrictions, settings.profile);
    }
    settings.given_settings = paths;
    check_required(mode, settings);
    if (mode_uses_setting(mode, "metadata.trust")) {
        read_metadata(given, settings);
        // There is no default folder: a name in the temporary directory must not decide
        // which peers are trusted.
        if (settings.metadata_dir.empty()) {
            throw StartError{"--metadata-dir is necessary"};
        }
        read_metadata_algorithms(given, settings);
        check_metadata_algorithms(settings.metadata_restrictions, settings.profile);
    }
    return settings;
}

bool mode_uses_setting(Mode mode, const std::string &path) {
    for (const SettingDefinition &definition : setting_definitions()) {
        if (definition.path == path) {
            return std::ranges::contains(definition.modes, mode);
        }
    }
    return false;
}

std::string required_settings_usage(Mode mode) {
    switch (mode) {
    case Mode::SP:
    case Mode::IDP:
        return "--descriptor FILE --active-key FILE --metadata-dir DIR";
    case Mode::PEERS:
        return "--metadata-dir DIR --metadata-trust signed|source";
    case Mode::FEED:
        return "--settings FILE --feed-input-dir DIR --store-dir DIR "
               "[--feed-certificates-dir DIR]";
    case Mode::PUBLISH:
        return "--publisher-key FILE --publisher-certificate FILE --store-dir DIR "
               "--publish-max-validity-seconds NUMBER";
    }
    return "";
}

// The words of the modes of a setting: "sp, idp".
static std::string modes_text(const std::vector<Mode> &modes) {
    std::string text;
    for (Mode mode : modes) {
        if (!text.empty()) {
            text += ", ";
        }
        text += mode_text(mode);
    }
    return text;
}

// The value of the option of a setting in the help: "NUMBER".
static std::string help_value(const SettingDefinition &definition) {
    switch (definition.type) {
    case SettingType::INTEGER:
        return "NUMBER";
    case SettingType::BOOLEAN:
        return "true|false";
    case SettingType::PATH:
        return "PATH";
    case SettingType::PATH_LIST:
        return "PATH (can be given more than one time)";
    case SettingType::HASHED_PATH_LIST:
        return "SHA256:FILE (can be given more than one time)";
    case SettingType::TEXT:
        return "TEXT";
    case SettingType::CHOICE: {
        std::string value;
        for (const std::string &choice : definition.choices) {
            if (!value.empty()) {
                value += "|";
            }
            value += choice;
        }
        return value;
    }
    case SettingType::CHOICE_LIST:
        return "ALGORITHM (can be given more than one time)";
    case SettingType::PROFILE:
    case SettingType::RESTRICTIONS:
    case SettingType::SOURCES:
        return "";
    }
    return "";
}

std::string settings_help_text(std::optional<Mode> mode) {
    std::string text =
        "  --settings FILE\n"
        "      A JSON file with settings. Its field mode is the mode of the command, and an\n"
        "      option overrides the file. The file names no path of a file or a folder.\n";
    for (const SettingDefinition &definition : setting_definitions()) {
        if (mode.has_value() && !mode_uses_setting(mode.value(), definition.path)) {
            continue;
        }
        std::string modes;
        if (!mode.has_value()) {
            modes = "      Modes: " + modes_text(definition.modes) + "\n";
        }
        if (is_file_object(definition)) {
            text += "  In the settings file: " + definition.path + "\n      " +
                    definition.description + "\n" + modes;
            continue;
        }
        text += "  " + option_name(definition.path) + " " + help_value(definition) + "\n";
        text += "      " + definition.description;
        if (definition.type == SettingType::INTEGER) {
            text += " From " + std::to_string(definition.minimum) + " to " +
                    std::to_string(definition.maximum) + ".";
        }
        if ((definition.type == SettingType::INTEGER || definition.type == SettingType::BOOLEAN) &&
            !definition.default_value.empty()) {
            text += " Default: " + definition.default_value + ".";
        }
        if (definition.type == SettingType::CHOICE_LIST) {
            text += " One of: " + joined(definition.choices) + ".";
        }
        if (is_option_only(definition)) {
            text += "\n      Only on the command line.\n" + modes;
        } else {
            text += "\n      In the settings file: " + definition.path + "\n" + modes;
        }
    }
    return text;
}

std::string settings_schema_text() {
    return std::string(settings_schema_bytes());
}
