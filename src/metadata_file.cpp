#include "metadata_file.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <string>

#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "handles.hpp"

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
    long opened = syscall(SYS_openat2, directory, name.c_str(), &how, sizeof(how));
    if (opened < 0 || opened > std::numeric_limits<std::int32_t>::max()) {
        result.status = errno == ENOENT ? MetadataFileStatus::MISSING
                                        : MetadataFileStatus::UNREADABLE;
        return result;
    }
    FileDescriptor file(static_cast<std::int32_t>(opened));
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
