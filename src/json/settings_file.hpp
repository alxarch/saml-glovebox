// The JSON of the settings file (settings.cpp). SPECIFICATION.md, section 13.3, and
// settings.schema.json.
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../profiles/profiles.hpp"

namespace json {

// The settings that a settings file gives.
struct SettingsFile {
    // The path of each setting of the file (setting_definitions()), with its values as
    // text, in the order of the file. A setting that is not a list has one value. A whole
    // number is its decimal digits, and true and false are the words.
    std::vector<std::pair<std::string, std::vector<std::string>>> values;
    // The `profile` field, if the file has it.
    std::optional<profiles::Selection> profile;
};

// The settings of the JSON text `bytes` of the settings file at `path`. Throws StartError
// if the text is not a JSON object, for a field that is not a setting, and for a value of
// the wrong JSON type. The values are not checked against the limits of the settings:
// read_settings checks them as the values of the options.
SettingsFile read_settings_file(std::string_view bytes, const std::string &path);

} // namespace json
