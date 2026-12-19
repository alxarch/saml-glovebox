// The directory with the metadata files of the peers. SPECIFICATION.md, section 9.1.
#pragma once

#include <filesystem>

#include "handles.hpp"

// Returns the absolute path of the metadata directory `configured`: the value of
// --metadata-dir. The directory must exist, and no other user must be able to write to it.
// There is no default: "" is refused.
//
// Throws StartError if the directory cannot be used.
std::filesystem::path prepare_metadata_dir(const std::filesystem::path &configured);

// Opens the metadata directory once, for the reads of the metadata files with openat2.
// Throws StartError if it cannot be opened.
FileDescriptor open_metadata_dir(const std::filesystem::path &path);
