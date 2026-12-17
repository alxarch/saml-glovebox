// The directory with the metadata files of the peers. SPECIFICATION.md, section 9.1.
#pragma once

#include <filesystem>

#include "handles.hpp"

// Returns the absolute path of the metadata directory.
//
// If `configured` is not "", it is that directory, which must exist.
//
// If `configured` is "", it is `saml-glovebox-UID/metadata` in the directory of TMPDIR, or
// in /tmp. The function makes it if it does not exist. The name is known to each user of
// the machine, so the function refuses it if it is a symbolic link, if a different user
// owns it, or if other users can write to it.
//
// Throws StartError if the directory cannot be used.
std::filesystem::path prepare_metadata_dir(const std::filesystem::path &configured);

// Opens the metadata directory once, for the reads of the metadata files with openat2.
// Throws StartError if it cannot be opened.
FileDescriptor open_metadata_dir(const std::filesystem::path &path);
