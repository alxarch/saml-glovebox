// Files that the process reads at start.
#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

// The bytes of a file. Throws StartError if the file cannot be read, or if it has more than
// `max_bytes`. `what` names the file in the error, for example "the descriptor".
std::string read_file(const std::filesystem::path &path, size_t max_bytes, const std::string &what);

// The SHA-256 of `bytes` as 64 lowercase hexadecimal digits.
std::string sha256_hex(const std::string &bytes);

// The SHA-1 of `bytes` as 40 lowercase hexadecimal digits. The name of a metadata file is
// the SHA-1 of an entity ID.
std::string sha1_hex(const std::string &bytes);

// The SHA-256 fingerprint of a certificate as 64 lowercase hexadecimal digits, from one of
// the two forms that a federation publishes: 64 hexadecimal digits, or 32 pairs of digits
// with a colon between them, in upper or lower case. Nothing for each other text.
std::optional<std::string> sha256_fingerprint(std::string_view text);

// The relative name of `path` beneath `folder`, or nothing if `path` is not beneath it. A
// relative `path` is relative to `folder`. The symbolic links of the two are resolved
// first, so a path that leaves the folder through a link or through ".." is not beneath
// it. The folder must exist. The name is for an open beneath the folder
// (open_file_beneath), which makes the same check again at the open.
std::optional<std::string> name_beneath(const std::filesystem::path &folder,
                                        std::string_view path_text);

// The directory part of a path: "/a/b" for "/a/b/c.json", and "." for "c.json".
std::filesystem::path directory_of(const std::filesystem::path &path);
