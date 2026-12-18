#include "metadata_file.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <string>

#include <sys/stat.h>
#include <unistd.h>

#include "folder.hpp"
#include "handles.hpp"

MetadataFile read_metadata_file(std::int32_t directory, const std::string &name,
                                std::size_t max_bytes) {
    MetadataFile result;
    FileDescriptor file;
    FolderOpen opened = open_file_beneath(directory, name, file);
    if (opened != FolderOpen::OK) {
        result.status = opened == FolderOpen::MISSING ? MetadataFileStatus::MISSING
                                                      : MetadataFileStatus::UNREADABLE;
        return result;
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
