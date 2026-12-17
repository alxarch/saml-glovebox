#include "metadata_file.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <deque>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "handles.hpp"

// Splits a relative path into components. Returns false when the path is empty, absolute,
// or has a ".." component.
static bool split_components(const std::string &path, std::vector<std::string> &parts) {
    parts.clear();
    if (path.empty() || path[0] == '/') {
        return false;
    }
    std::size_t start = 0;
    while (start < path.size()) {
        std::size_t end = path.find('/', start);
        if (end == std::string::npos) {
            end = path.size();
        }
        std::string part = path.substr(start, end - start);
        if (!part.empty() && part != ".") {
            if (part == "..") {
                return false;
            }
            parts.push_back(std::move(part));
        }
        if (end == path.size()) {
            break;
        }
        start = end + 1;
    }
    return !parts.empty();
}

// Follows a path beneath the open metadata directory with openat when openat2 is not
// available, as under Rosetta. A symbolic link is followed only when its relative target
// stays beneath the directory.
static MetadataFileStatus open_contained(std::int32_t directory, const std::string &name,
                                         FileDescriptor &file) {
    std::vector<std::string> parts;
    if (!split_components(name, parts)) {
        return MetadataFileStatus::UNREADABLE;
    }
    std::deque<std::string> pending;
    for (std::string &part : parts) {
        pending.push_back(std::move(part));
    }
    std::int32_t current = directory;
    FileDescriptor owned;
    std::size_t symlinks = 0;
    while (!pending.empty()) {
        std::string part = std::move(pending.front());
        pending.pop_front();
        bool last = pending.empty();
        if (last) {
            int32_t opened =
                openat(current, part.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
            if (opened >= 0) {
                FileDescriptor candidate(opened);
                struct stat status = {};
                if (fstat(candidate.value, &status) != 0 || !S_ISREG(status.st_mode)) {
                    return MetadataFileStatus::UNREADABLE;
                }
                file = std::move(candidate);
                return MetadataFileStatus::OK;
            }
            if (errno == ENOENT) {
                return MetadataFileStatus::MISSING;
            }
            if (errno != ELOOP) {
                return MetadataFileStatus::UNREADABLE;
            }
        }
        int32_t opened = openat(current, part.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (opened < 0) {
            return errno == ENOENT ? MetadataFileStatus::MISSING
                                   : MetadataFileStatus::UNREADABLE;
        }
        FileDescriptor node(opened);
        struct stat status = {};
        if (fstat(node.value, &status) != 0) {
            return MetadataFileStatus::UNREADABLE;
        }
        if (S_ISLNK(status.st_mode)) {
            if (++symlinks > 40) {
                return MetadataFileStatus::UNREADABLE;
            }
            std::array<char, 4096> target = {};
            ssize_t length = readlinkat(node.value, "", target.data(), target.size() - 1);
            if (length <= 0 || static_cast<std::size_t>(length) >= target.size()) {
                return MetadataFileStatus::UNREADABLE;
            }
            std::string link(target.data(), static_cast<std::size_t>(length));
            std::vector<std::string> link_parts;
            if (!split_components(link, link_parts)) {
                return MetadataFileStatus::UNREADABLE;
            }
            for (auto it = link_parts.rbegin(); it != link_parts.rend(); ++it) {
                pending.push_front(*it);
            }
            continue;
        }
        if (last) {
            return MetadataFileStatus::UNREADABLE;
        }
        if (!S_ISDIR(status.st_mode)) {
            return MetadataFileStatus::UNREADABLE;
        }
        owned = std::move(node);
        current = owned.value;
    }
    return MetadataFileStatus::UNREADABLE;
}

MetadataFile read_metadata_file(std::int32_t directory, const std::string &name,
                                std::size_t max_bytes) {
    MetadataFile result;
    struct open_how how = {};
    how.flags = static_cast<std::uint64_t>(O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    // RESOLVE_BENEATH: a symbolic link is followed only if its target is under the metadata
    // directory. A Kubernetes ConfigMap or Secret file is a link to ..data/<name>, and
    // ..data is a link to the directory of the present version: both are beneath it.
    // RESOLVE_NO_MAGICLINKS: a link of /proc, such as /proc/self/fd/N, is not followed.
    how.resolve = static_cast<std::uint64_t>(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS);
    errno = 0;
    long opened = syscall(SYS_openat2, directory, name.c_str(), &how, sizeof(how));
    FileDescriptor file;
    if (opened < 0 || opened > std::numeric_limits<std::int32_t>::max()) {
        // Fil-C returns the error value as an unsigned 32-bit value, not -1.
        int error = errno;
        if (error == ENOSYS) {
            MetadataFileStatus fallback = open_contained(directory, name, file);
            if (fallback != MetadataFileStatus::OK) {
                result.status = fallback;
                return result;
            }
        } else {
            result.status =
                error == ENOENT ? MetadataFileStatus::MISSING : MetadataFileStatus::UNREADABLE;
            return result;
        }
    } else {
        file = FileDescriptor(static_cast<std::int32_t>(opened));
    }
    struct stat status = {};
    if (fstat(file.value, &status) != 0 || !S_ISREG(status.st_mode)) {
        result.status = MetadataFileStatus::UNREADABLE;
        return result;
    }

    // Read all of the file, also when the system returns fewer bytes than the buffer has.
    std::array<char, 65536> buffer = {};
    MetadataFileStatus read_status = MetadataFileStatus::OK;
    for (;;) {
        ssize_t count = read(file.value, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            read_status = MetadataFileStatus::READ_ERROR;
            break;
        }
        if (count == 0) {
            break;
        }
        result.bytes.append(buffer.data(), static_cast<std::size_t>(count));
        if (result.bytes.size() > max_bytes) {
            read_status = MetadataFileStatus::TOO_LARGE;
            break;
        }
    }

    std::int32_t descriptor = file.value;
    file.value = -1;
    bool close_failed = close(descriptor) != 0;
    if (read_status != MetadataFileStatus::OK) {
        result.status = read_status;
        result.bytes.clear();
        return result;
    }
    if (close_failed) {
        result.status = MetadataFileStatus::READ_ERROR;
        result.bytes.clear();
        return result;
    }
    result.status = MetadataFileStatus::OK;
    result.modified_seconds = static_cast<std::int64_t>(status.st_mtime);
    return result;
}
