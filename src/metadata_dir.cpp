#include "metadata_dir.hpp"

#include <array>
#include <climits>
#include <filesystem>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "handles.hpp"
#include "refusal.hpp"

// The absolute path of a directory that exists, with no symbolic link in it.
static std::filesystem::path absolute_path(const std::filesystem::path &path) {
    std::array<char, PATH_MAX> resolved = {};
    if (realpath(path.c_str(), resolved.data()) == nullptr) {
        throw StartError{"the metadata directory does not exist: " + path.string()};
    }
    return std::filesystem::path(resolved.data());
}

std::filesystem::path prepare_metadata_dir(const std::filesystem::path &configured) {
    // There is no default folder. The check of the necessary settings refuses a start with
    // no folder before this; the function does not go on with "" in any case.
    if (configured.empty()) {
        throw StartError{"--metadata-dir is necessary"};
    }
    std::filesystem::path path = absolute_path(configured);
    struct stat status;
    if (stat(path.c_str(), &status) != 0 || !S_ISDIR(status.st_mode)) {
        throw StartError{"the metadata directory is not a directory: " + configured.string()};
    }
    // A file in this directory can add an identity provider. Only the caller must be
    // able to write it.
    if ((status.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        throw StartError{"other users can write to the metadata directory: " + path.string()};
    }
    return path;
}

FileDescriptor open_metadata_dir(const std::filesystem::path &path) {
    FileDescriptor directory(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (directory.value < 0) {
        throw StartError{"the metadata directory cannot be opened: " + path.string()};
    }
    return directory;
}
