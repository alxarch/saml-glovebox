// The settings file with yyjson. The file is read as JSON values. The `mode` field names the
// mode of the file, and the table of the settings (setting_definitions()) gives the other
// fields and their types: the options, --help
// and the file have the one table. settings.schema.json states the same fields; a test
// compares the schema and the table.
#include "settings_file.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <string>

#include "../descriptor_forms.hpp"
#include "../files.hpp"
#include "../limits.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"
#include "levels.hpp"
#include "yy.hpp"

namespace json {

// The words of a list of the file: one at least, and each one time.
static std::vector<std::string> word_list(yyjson_val *value, const std::string &source) {
    if (!yyjson_is_arr(value)) {
        throw StartError{source + " must be a list of text"};
    }
    std::vector<std::string> words;
    for (yyjson_val *item : items_of(value)) {
        std::optional<std::string> word = text_of(item);
        if (!word.has_value()) {
            throw StartError{source + " must be a list of text"};
        }
        if (std::ranges::contains(words, word.value())) {
            throw StartError{source + " has the word two times: " + word.value()};
        }
        words.push_back(word.value());
    }
    if (words.empty()) {
        throw StartError{source + " is an empty list: with no rule, leave the field out"};
    }
    return words;
}

// The values of one setting of the file as text.
static std::vector<std::string> setting_values(const SettingDefinition &definition,
                                               yyjson_val *value) {
    std::string source = "the field " + definition.path + " of the settings file";
    // The file names no path and cannot turn the restrictions off, with each value.
    if (is_option_only(definition)) {
        throw StartError{source +
                         " is only a command line option: " + option_name(definition.path)};
    }
    if (is_file_object(definition)) {
        throw StartError{source + " is read by the reader of its object"};
    }
    if (definition.type == SettingType::INTEGER) {
        std::optional<int64_t> number = integer_of(value);
        if (!number.has_value() || number.value() < 0) {
            throw StartError{source + " must be a whole number"};
        }
        return {std::to_string(number.value())};
    }
    if (definition.type == SettingType::BOOLEAN) {
        if (!yyjson_is_bool(value)) {
            throw StartError{source + " must be true or false"};
        }
        if (yyjson_get_bool(value)) {
            return {"true"};
        }
        return {"false"};
    }
    if (definition.type == SettingType::CHOICE_LIST) {
        return word_list(value, source);
    }
    std::optional<std::string> text = text_of(value);
    if (!text.has_value()) {
        throw StartError{source + " must be text"};
    }
    return {text.value()};
}

// The one profile object of the form {"name": "web_sso"}. A tagged union with one member,
// so that a later profile setting cannot silently take the wrong branch.
static profiles::Profile profile_name_of_object(yyjson_val *value, const std::string &source) {
    if (!yyjson_is_obj(value)) {
        throw StartError{source + " must be an object with a name"};
    }
    std::vector<std::pair<std::string, yyjson_val *>> members = members_of(value);
    if (members.empty()) {
        throw StartError{source + " must have a name"};
    }
    const std::pair<std::string, yyjson_val *> &member = members[0];
    if (member.first != "name" || members.size() != 1) {
        throw StartError{source + " must have only a name"};
    }
    std::optional<std::string> name = text_of(member.second);
    if (!name.has_value()) {
        throw StartError{source + ".name must be text"};
    }
    std::optional<profiles::Profile> profile = profiles::from_text(name.value());
    if (!profile.has_value()) {
        throw StartError{source + ".name must be one of: " + profiles::names_text()};
    }
    return profile.value();
}

// The profile setting: {"default": {"name": "..."}, "peers": {"entity ID": {"name": "..."}}}.
// Both members are optional; an empty object is web_sso for all peers. Exact entity IDs
// only, with no duplicate IDs.
static profiles::Selection read_profile_object(yyjson_val *value, const std::string &source) {
    if (!yyjson_is_obj(value)) {
        throw StartError{source + " must be an object"};
    }
    profiles::Selection selection;
    bool has_default = false;
    bool has_peers = false;
    for (const std::pair<std::string, yyjson_val *> &member : members_of(value)) {
        if (member.first == "default") {
            if (has_default) {
                throw StartError{source + " has the field default two times"};
            }
            selection.default_profile = profile_name_of_object(member.second, source + ".default");
            has_default = true;
        } else if (member.first == "peers") {
            if (has_peers) {
                throw StartError{source + " has the field peers two times"};
            }
            if (!yyjson_is_obj(member.second)) {
                throw StartError{source + ".peers must be an object"};
            }
            for (const std::pair<std::string, yyjson_val *> &peer : members_of(member.second)) {
                const std::string &entity_id = peer.first;
                if (entity_id.empty() || entity_id.size() > MAX_ENTITY_ID_BYTES) {
                    throw StartError{source + ".peers has an empty or too long entity ID"};
                }
                if (selection.peers.count(entity_id) > 0) {
                    throw StartError{source + ".peers names the entity two times: " + entity_id};
                }
                selection.peers[entity_id] =
                    profile_name_of_object(peer.second, source + ".peers." + entity_id);
            }
            has_peers = true;
        } else {
            throw StartError{source + " has a field that is not known: " + member.first};
        }
    }
    return selection;
}

static StartError unknown_algorithm(const std::string &source, const std::string &word) {
    return StartError{source + " has an algorithm that is not known: " + word};
}

static SignaturePolicy read_restricted_policy(yyjson_val *value, const std::string &source) {
    std::optional<SignaturePolicy> policy =
        text_of(value).and_then(verification_signature_policy_from_text);
    if (policy != SignaturePolicy::RESPONSE && policy != SignaturePolicy::ASSERTIONS &&
        policy != SignaturePolicy::BOTH) {
        throw StartError{source + " must be one of: response, assertions, both"};
    }
    return policy.value();
}

// The rules of one peer or of the default: {"signature_algorithms": ["rsa-sha256"]}. Each rule
// is optional.
static Restrictions read_restriction_rules(yyjson_val *value, const std::string &source) {
    if (!yyjson_is_obj(value)) {
        throw StartError{source + " must be an object"};
    }
    Restrictions restrictions;
    std::set<std::string> seen;
    for (const std::pair<std::string, yyjson_val *> &member : members_of(value)) {
        const std::string list = source + "." + member.first;
        if (!seen.insert(member.first).second) {
            throw StartError{source + " has the field " + member.first + " two times"};
        }
        if (member.first == "signature_algorithms") {
            std::vector<SignatureMethod> methods;
            for (const std::string &word : word_list(member.second, list)) {
                std::optional<SignatureMethod> method = signature_method_from_word(word);
                if (!method.has_value()) {
                    throw unknown_algorithm(list, word);
                }
                methods.push_back(method.value());
            }
            restrictions.signature_algorithms = methods;
        } else if (member.first == "digest_algorithms") {
            std::vector<DigestMethod> methods;
            for (const std::string &word : word_list(member.second, list)) {
                std::optional<DigestMethod> method = digest_method_from_word(word);
                if (!method.has_value()) {
                    throw unknown_algorithm(list, word);
                }
                methods.push_back(method.value());
            }
            restrictions.digest_algorithms = methods;
        } else if (member.first == "encryption_algorithms") {
            std::vector<EncryptionMethod> methods;
            for (const std::string &word : word_list(member.second, list)) {
                std::optional<EncryptionMethod> method = encryption_method_from_word(word);
                if (!method.has_value()) {
                    throw unknown_algorithm(list, word);
                }
                methods.push_back(method.value());
            }
            restrictions.encryption_algorithms = methods;
        } else if (member.first == "key_transport_algorithms") {
            std::vector<KeyEncryption> methods;
            for (const std::string &word : word_list(member.second, list)) {
                std::optional<KeyEncryption> method = key_encryption_from_word(word);
                if (!method.has_value()) {
                    throw unknown_algorithm(list, word);
                }
                methods.push_back(method.value());
            }
            restrictions.key_transport_algorithms = methods;
        } else if (member.first == "signature_policy") {
            restrictions.signature_policy = read_restricted_policy(member.second, list);
        } else if (member.first == "require") {
            for (const std::string &word : word_list(member.second, list)) {
                std::optional<RequiredProperty> property = required_property_from_word(word);
                if (!property.has_value()) {
                    throw StartError{list + " has a word that is not known: " + word};
                }
                restrictions.require.push_back(property.value());
            }
        } else {
            throw StartError{source + " has a field that is not known: " + member.first};
        }
    }
    return restrictions;
}

// The restrictions setting: {"default": {RULES}, "peers": {"entity ID": {RULES}}}. Both
// members are optional. Exact entity IDs only, with no duplicate IDs.
static RestrictionSelection read_restrictions_object(yyjson_val *value, const std::string &source) {
    if (!yyjson_is_obj(value)) {
        throw StartError{source + " must be an object"};
    }
    RestrictionSelection selection;
    std::set<std::string> seen;
    for (const std::pair<std::string, yyjson_val *> &member : members_of(value)) {
        if (!seen.insert(member.first).second) {
            throw StartError{source + " has the field " + member.first + " two times"};
        }
        if (member.first == "default") {
            selection.default_restrictions =
                read_restriction_rules(member.second, source + ".default");
        } else if (member.first == "peers") {
            if (!yyjson_is_obj(member.second)) {
                throw StartError{source + ".peers must be an object"};
            }
            for (const std::pair<std::string, yyjson_val *> &peer : members_of(member.second)) {
                const std::string &entity_id = peer.first;
                if (entity_id.empty() || entity_id.size() > MAX_ENTITY_ID_BYTES) {
                    throw StartError{source + ".peers has an empty or too long entity ID"};
                }
                if (selection.peers.count(entity_id) > 0) {
                    throw StartError{source + ".peers names the entity two times: " + entity_id};
                }
                selection.peers[entity_id] =
                    read_restriction_rules(peer.second, source + ".peers." + entity_id);
            }
        } else {
            throw StartError{source + " has a field that is not known: " + member.first};
        }
    }
    return selection;
}

// The most certificates that one feed source pins.
static const size_t MAX_SOURCE_CERTIFICATES = 16;

// One pinned certificate of a source: {"sha256": "3F:9A:...", "path": "federation.pem"}.
// The two members are necessary.
static FeedCertificateSetting source_certificate(yyjson_val *value, const std::string &source) {
    const std::string form = source + ".certificates must be a list of objects with the "
                                      "members sha256 and path";
    if (!yyjson_is_obj(value)) {
        throw StartError{form};
    }
    std::optional<std::string> sha256;
    std::optional<std::string> path;
    for (const std::pair<std::string, yyjson_val *> &member : members_of(value)) {
        if (member.first == "sha256" && !sha256.has_value()) {
            sha256 = text_of(member.second);
            if (!sha256.has_value()) {
                throw StartError{form};
            }
        } else if (member.first == "path" && !path.has_value()) {
            path = text_of(member.second);
            if (!path.has_value() || path.value().empty()) {
                throw StartError{form};
            }
        } else {
            throw StartError{source +
                             ".certificates has a field that is not known or is "
                             "given two times: " +
                             member.first};
        }
    }
    if (!sha256.has_value() || !path.has_value()) {
        throw StartError{form};
    }
    std::optional<std::string> digits = sha256_fingerprint(sha256.value());
    if (!digits.has_value()) {
        throw StartError{source +
                         ".certificates has a sha256 that is not a SHA-256 "
                         "fingerprint: 64 hexadecimal digits, or 32 pairs of digits "
                         "with a colon between them. A SHA-1 fingerprint is not "
                         "accepted: " +
                         sha256.value()};
    }
    return {.sha256 = digits.value(), .path = path.value()};
}

// The pinned certificates of a source: a list of 1 to 16 objects.
static std::vector<FeedCertificateSetting> source_certificates(yyjson_val *value,
                                                               const std::string &source) {
    if (!yyjson_is_arr(value)) {
        throw StartError{source + ".certificates must be a list of objects with the members "
                                  "sha256 and path"};
    }
    std::vector<FeedCertificateSetting> certificates;
    for (yyjson_val *item : items_of(value)) {
        certificates.push_back(source_certificate(item, source));
    }
    if (certificates.empty() || certificates.size() > MAX_SOURCE_CERTIFICATES) {
        throw StartError{source + ".certificates must have 1 to 16 certificates"};
    }
    return certificates;
}

// One feed source: {"mode": "signature", "certificates": [...], "require_valid_until": true}
// or {"mode": "configured", "require_valid_until": false}. A tagged union: each mode has only
// its own members, and each member is necessary.
static FeedSourceSetting read_feed_source(yyjson_val *value, const std::string &source) {
    if (!yyjson_is_obj(value)) {
        throw StartError{source + " must be an object"};
    }
    std::optional<std::string> mode;
    std::optional<std::vector<FeedCertificateSetting>> certificates;
    std::optional<bool> require_valid_until;
    for (const std::pair<std::string, yyjson_val *> &member : members_of(value)) {
        if (member.first == "mode" && !mode.has_value()) {
            mode = text_of(member.second);
            if (!mode.has_value()) {
                throw StartError{source + ".mode must be text"};
            }
        } else if (member.first == "certificates" && !certificates.has_value()) {
            certificates = source_certificates(member.second, source);
        } else if (member.first == "require_valid_until" && !require_valid_until.has_value()) {
            if (!yyjson_is_bool(member.second)) {
                throw StartError{source + ".require_valid_until must be true or false"};
            }
            require_valid_until = yyjson_get_bool(member.second);
        } else {
            throw StartError{
                source + " has a field that is not known or is given two times: " + member.first};
        }
    }
    if (!require_valid_until.has_value()) {
        throw StartError{source + " has no require_valid_until"};
    }
    FeedSourceSetting result = {.require_valid_until = require_valid_until.value()};
    if (mode == "signature") {
        if (!certificates.has_value()) {
            throw StartError{source + " has the mode signature and no certificates"};
        }
        result.signature = true;
        result.certificates = certificates.value();
    } else if (mode == "configured") {
        if (certificates.has_value()) {
            throw StartError{source + " has the mode configured and certificates"};
        }
        result.signature = false;
    } else {
        throw StartError{source + ".mode must be signature or configured"};
    }
    return result;
}

// The feed.sources setting: an object with one member for each source, by exact URL.
static std::map<std::string, FeedSourceSetting> read_feed_sources(yyjson_val *value,
                                                                  const std::string &source) {
    if (!yyjson_is_obj(value)) {
        throw StartError{source + " must be an object"};
    }
    std::map<std::string, FeedSourceSetting> sources;
    for (const std::pair<std::string, yyjson_val *> &member : members_of(value)) {
        if (!is_source_url(member.first)) {
            throw StartError{source +
                             " has a name that is not an http, https or file URL: " + member.first};
        }
        if (sources.count(member.first) > 0) {
            throw StartError{source + " names the source two times: " + member.first};
        }
        sources[member.first] = read_feed_source(member.second, source + "." + member.first);
    }
    if (sources.empty()) {
        throw StartError{source + " must have one source at least"};
    }
    return sources;
}

// Refuses a setting that the root of the file gives by its path, such as "limits.elements".
// Its one form in the file is the field in its group, as in settings.schema.json. A setting
// that is only an option, and a name that is not known, get their own errors later.
static void refuse_path_as_name(const std::string &name) {
    const size_t dot = name.find('.');
    if (dot == std::string::npos) {
        return;
    }
    for (const SettingDefinition &definition : setting_definitions()) {
        if (definition.path == name && !is_option_only(definition)) {
            throw StartError{"the settings file has the field " + name + ": write it as " +
                             name.substr(dot + 1) + " in the object " + name.substr(0, dot)};
        }
    }
}

// Reads one object of the settings file, in the order of the text. `prefix` is the path of
// the object with a dot at its end, or "" for the root. The function calls itself for an
// object in the object: the table has two levels, and a deeper object is an unknown field.
// The settings profile, restrictions and feed.sources are nested objects of their own, and
// each one has its reader.
// `seen` has each path that the file already gave, so that a repeated group or setting is
// refused.
static void read_file_object(yyjson_val *object, const std::string &prefix,
                             std::set<std::string> &seen, SettingsFile &file) {
    for (const std::pair<std::string, yyjson_val *> &member : members_of(object)) {
        if (prefix.empty()) {
            refuse_path_as_name(member.first);
        }
        std::string path = prefix + member.first;
        if (!seen.insert(path).second) {
            throw StartError{"the settings file has the field " + path + " two times"};
        }

        if (prefix.empty() && path == "mode") {
            file.mode = text_of(member.second);
            if (!file.mode.has_value()) {
                throw StartError{"the field mode of the settings file must be text"};
            }
            continue;
        }
        if (prefix.empty() && path == "profile") {
            file.profile =
                read_profile_object(member.second, "the field profile of the settings file");
            continue;
        }
        if (prefix.empty() && path == "restrictions") {
            file.restrictions = read_restrictions_object(
                member.second, "the field restrictions of the settings file");
            continue;
        }
        if (path == "feed.sources") {
            file.feed_sources =
                read_feed_sources(member.second, "the field feed.sources of the settings file");
            continue;
        }

        bool is_setting = false;
        bool is_group = false;
        for (const SettingDefinition &definition : setting_definitions()) {
            if (definition.path == path) {
                is_setting = true;
                file.values.push_back(
                    std::make_pair(path, setting_values(definition, member.second)));
            } else if (definition.path.compare(0, path.size() + 1, path + ".") == 0) {
                is_group = true;
            }
        }
        if (is_group && yyjson_is_obj(member.second)) {
            read_file_object(member.second, path + ".", seen, file);
        } else if (!is_setting) {
            throw StartError{"the settings file has a field that is not known: " + path};
        }
    }
}

SettingsFile read_settings_file(std::string_view bytes, const std::string &path) {
    // The depth check is before the parser, as for a request and a descriptor: the parser
    // uses memory for each level, and the settings file is read at start.
    if (json_depth(bytes) > MAX_JSON_DEPTH) {
        throw StartError{"the settings file has too many JSON levels: " + path};
    }
    Doc document = read_document(bytes);
    if (document == nullptr) {
        throw StartError{"the settings file is not JSON: " + path};
    }
    yyjson_val *root = yyjson_doc_get_root(document.get());
    if (!yyjson_is_obj(root)) {
        throw StartError{"the settings file must be a JSON object: " + path};
    }
    SettingsFile file;
    std::set<std::string> seen;
    read_file_object(root, "", seen, file);
    return file;
}

} // namespace json
