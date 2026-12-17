// The file helpers and logo path rules that the publication methods share.
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Adds the separator between a directory and a name.
std::string join(const std::string &directory, const std::string &name);
bool is_directory(const std::string &path);
bool path_exists(const std::string &path);
// The bytes of a file of at most `max_bytes`, or nothing if it does not exist, cannot be
// read, or is larger.
std::optional<std::string> read_limited(const std::string &path, size_t max_bytes);
// Each function below throws the internal error "io" when the system refuses.
void make_directory(const std::string &path);
void sync_directory(const std::string &path);
void write_new_file(const std::string &path, const std::string &bytes);
void write_file_atomically(const std::string &directory, const std::string &name,
                           const std::string &bytes);
void remove_tree(const std::string &path);
void rename_path(const std::string &from, const std::string &to);

// The text of an mdui:Logo with a path (SPECIFICATION.md, section 13.5.14), from its text
// with the white space at its two ends removed: an http or https URL with no white space of
// at most 2048 bytes, as it is; or a base64 data URL of an image type of at most 1.5 MiB,
// with each white space character removed. Nothing for a text with no path. The data is not
// decoded.
std::optional<std::string> logo_path_text(std::string_view text);

// The path of a logo text of logo_path_text: "<SHA-256 of the text, 64 hex>.png".
std::string logo_path(const std::string &text);
