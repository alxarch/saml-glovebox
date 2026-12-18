// Files that the process reads at start.
#pragma once

#include <filesystem>
#include <string>

// The bytes of a file. Throws StartError if the file cannot be read, or if it has more than
// `max_bytes`. `what` names the file in the error, for example "the descriptor".
std::string read_file(const std::filesystem::path &path, size_t max_bytes, const std::string &what);

// The SHA-256 of `bytes` as 64 lowercase hexadecimal digits.
std::string sha256_hex(const std::string &bytes);

// The SHA-1 of `bytes` as 40 lowercase hexadecimal digits. The name of a metadata file is
// the SHA-1 of an entity ID.
std::string sha1_hex(const std::string &bytes);

// The directory part of a path: "/a/b" for "/a/b/c.json", and "." for "c.json".
std::filesystem::path directory_of(const std::filesystem::path &path);
