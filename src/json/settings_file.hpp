// The JSON of the settings file (settings.cpp). SPECIFICATION.md, section 13.3, and
// settings.schema.json.
#pragma once

#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../profiles/profiles.hpp"
#include "../restrictions.hpp"
#include "../settings.hpp"

namespace json {

// The settings that a settings file gives.
struct SettingsFile {
    // The `mode` field: the role mode of the file ("sp"). A settings file is for one mode, and
    // read_settings refuses a file without it or of another mode.
    std::optional<std::string> mode;
    // The path of each setting of the file (setting_definitions()), with its values as
    // text, in the order of the file. A setting that is not a list has one value. A whole
    // number is its decimal digits, and true and false are the words.
    std::vector<std::pair<std::string, std::vector<std::string>>> values;
    // The `profile` field, if the file has it.
    std::optional<profiles::Selection> profile;
    // The `restrictions` field, if the file has it.
    std::optional<RestrictionSelection> restrictions;
    // The `feed.sources` field, if the file has it. The fingerprint of each certificate is
    // 64 lowercase hexadecimal digits, and its path is as the file has it.
    std::optional<std::map<std::string, FeedSourceSetting>> feed_sources;
};

// The settings of the JSON text `bytes` of the settings file at `path`. Throws StartError
// if the text is not a JSON object, for a field that is not a setting, and for a value of
// the wrong JSON type. The values are not checked against the limits of the settings:
// read_settings checks them as the values of the options.
SettingsFile read_settings_file(std::string_view bytes, const std::string &path);

} // namespace json
