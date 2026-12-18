#include "metadata_dir.hpp"

#include <array>
#include <cerrno>
#include <climits>
#include <cstdlib>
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

// Makes one directory of the default path if it does not exist, and checks that it is safe.
static void make_private_directory(const std::filesystem::path &path) {
    const std::string path_text = path.string();
    // 0700: only the user of the process can read and write it.
    if (mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) {
        throw StartError{"the metadata directory cannot be made: " + path_text};
    }
    struct stat status;
    // lstat gives the state of a symbolic link itself, and does not follow it.
    if (lstat(path.c_str(), &status) != 0) {
        throw StartError{"the metadata directory cannot be read: " + path_text};
    }
    if (S_ISLNK(status.st_mode) || !S_ISDIR(status.st_mode)) {
        throw StartError{"the default metadata directory is not a directory: " + path_text};
    }
    if (status.st_uid != getuid()) {
        throw StartError{"a different user owns the default metadata directory: " + path_text};
    }
    if ((status.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        throw StartError{"other users can write to the default metadata directory: " + path_text};
    }
}

std::filesystem::path prepare_metadata_dir(const std::filesystem::path &configured) {
    if (!configured.empty()) {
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

    std::filesystem::path base = "/tmp";
    const char *tmpdir = std::getenv("TMPDIR");
    if (tmpdir != nullptr && tmpdir[0] != '\0') {
        base = tmpdir;
    }
    std::filesystem::path parent =
        absolute_path(base) / ("saml-glovebox-" + std::to_string(getuid()));
    make_private_directory(parent);
    std::filesystem::path path = parent / "metadata";
    make_private_directory(path);
    return path;
}

FileDescriptor open_metadata_dir(const std::filesystem::path &path) {
    FileDescriptor directory(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (directory.value < 0) {
        throw StartError{"the metadata directory cannot be opened: " + path.string()};
    }
    return directory;
}
