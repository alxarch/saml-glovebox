#include "metadata_dir.hpp"

#include <array>
#include <cerrno>
#include <climits>
#include <cstdlib>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "handles.hpp"
#include "refusal.hpp"

// The absolute path of a directory that exists, with no symbolic link in it.
static std::string absolute_path(const std::string &path) {
    std::array<char, PATH_MAX> resolved = {};
    if (realpath(path.c_str(), resolved.data()) == nullptr) {
        throw StartError{"the metadata directory does not exist: " + path};
    }
    return std::string(resolved.data());
}

// Makes one directory of the default path if it does not exist, and checks that it is safe.
static void make_private_directory(const std::string &path) {
    // 0700: only the user of the process can read and write it.
    if (mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) {
        throw StartError{"the metadata directory cannot be made: " + path};
    }
    struct stat status;
    // lstat gives the state of a symbolic link itself, and does not follow it.
    if (lstat(path.c_str(), &status) != 0) {
        throw StartError{"the metadata directory cannot be read: " + path};
    }
    if (S_ISLNK(status.st_mode) || !S_ISDIR(status.st_mode)) {
        throw StartError{"the default metadata directory is not a directory: " + path};
    }
    if (status.st_uid != getuid()) {
        throw StartError{"a different user owns the default metadata directory: " + path};
    }
    if ((status.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        throw StartError{"other users can write to the default metadata directory: " + path};
    }
}

std::string prepare_metadata_dir(const std::string &configured) {
    if (!configured.empty()) {
        std::string path = absolute_path(configured);
        struct stat status;
        if (stat(path.c_str(), &status) != 0 || !S_ISDIR(status.st_mode)) {
            throw StartError{"the metadata directory is not a directory: " + configured};
        }
        // A file in this directory can add an identity provider. Only the caller must be
        // able to write it.
        if ((status.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            throw StartError{"other users can write to the metadata directory: " + path};
        }
        return path;
    }

    std::string base = "/tmp";
    const char *tmpdir = std::getenv("TMPDIR");
    if (tmpdir != nullptr && tmpdir[0] != '\0') {
        base = tmpdir;
    }
    std::string parent = absolute_path(base) + "/saml-glovebox-" + std::to_string(getuid());
    make_private_directory(parent);
    std::string path = parent + "/metadata";
    make_private_directory(path);
    return path;
}

FileDescriptor open_metadata_dir(const std::string &path) {
    FileDescriptor directory(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (directory.value < 0) {
        throw StartError{"the metadata directory cannot be opened: " + path};
    }
    return directory;
}
