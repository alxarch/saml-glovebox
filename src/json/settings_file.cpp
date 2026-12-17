// The settings file with yyjson. The file is read as JSON values, and the table of the
// settings (setting_definitions()) gives the fields and their types: the options, --help
// and the file have the one table. settings.schema.json states the same fields; a test
// compares the schema and the table.
#include "settings_file.hpp"

#include <cstdint>
#include <set>
#include <string>

#include "../limits.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"
#include "levels.hpp"
#include "yy.hpp"

namespace json {

// The values of one setting of the file as text.
static std::vector<std::string> setting_values(const SettingDefinition &definition,
                                               yyjson_val *value) {
    std::string source = "the field " + definition.path + " of the settings file";
    if (definition.type == SettingType::PROFILE) {
        throw StartError{source + " is read by the profile reader"};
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
    if (definition.type == SettingType::PATH_LIST) {
        if (!yyjson_is_arr(value)) {
            throw StartError{source + " must be a list of text"};
        }
        std::vector<std::string> values;
        for (yyjson_val *item : items_of(value)) {
            std::optional<std::string> text = text_of(item);
            if (!text.has_value()) {
                throw StartError{source + " must be a list of text"};
            }
            values.push_back(text.value());
        }
        return values;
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

// Reads one object of the settings file, in the order of the text. `prefix` is the path of
// the object with a dot at its end, or "" for the root. The function calls itself for an
// object in the object: the table has two levels, and a deeper object is an unknown field.
// The profile setting is a nested object of its own and is read by read_profile_object.
// `seen` has each path that the file already gave, so that a repeated group or setting is
// refused.
static void read_file_object(yyjson_val *object, const std::string &prefix,
                             std::set<std::string> &seen, SettingsFile &file) {
    for (const std::pair<std::string, yyjson_val *> &member : members_of(object)) {
        std::string path = prefix + member.first;
        if (!seen.insert(path).second) {
            throw StartError{"the settings file has the field " + path + " two times"};
        }

        if (prefix.empty() && path == "profile") {
            file.profile =
                read_profile_object(member.second, "the field profile of the settings file");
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
