// The logo path rules that the publication methods share.
#pragma once

#include <optional>
#include <string>
#include <string_view>

// The text of an mdui:Logo with a path (SPECIFICATION.md, section 13.5.1), from its text
// with the white space at its two ends removed: an http or https URL with no white space of
// at most 2048 bytes, as it is; or a base64 data URL of an image type of at most 1.5 MiB,
// with each white space character removed. Nothing for a text with no path. The data is not
// decoded. This is wider than is_logo_url in the types, because the host converts each image
// to PNG, and stricter in the form, because the host decodes the data.
std::optional<std::string> logo_path_text(std::string_view text);

// The path of a logo text of logo_path_text: "<SHA-256 of the text, 64 hex>.png".
std::string logo_path(const std::string &text);
