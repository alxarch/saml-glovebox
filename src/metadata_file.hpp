// One read of a metadata file from the open metadata directory. SPECIFICATION.md, section 9.2.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

// The outcome of reading one metadata file. MISSING is only the absence of the name: a
// file that exists but cannot be used is UNREADABLE, TOO_LARGE or READ_ERROR.
enum class MetadataFileStatus : std::uint8_t {
    OK,
    MISSING,
    TOO_LARGE,
    UNREADABLE,
    READ_ERROR,
};

struct MetadataFile {
    MetadataFileStatus status = MetadataFileStatus::MISSING;
    // The bytes of the file, only for OK.
    std::string bytes;
    // The modification time of the file that was opened, in seconds from 1970-01-01.
    // Only for OK.
    std::int64_t modified_seconds = 0;
};

// Reads `name` in the directory `directory`, with `max_bytes` as the maximum size. A
// symbolic link is followed only when it resolves inside the directory, as a file of a
// Kubernetes ConfigMap or Secret volume does. The bytes, the file type and the modification
// time all come from one open descriptor: a different file at the same path after the open
// does not change them.
MetadataFile read_metadata_file(std::int32_t directory, const std::string &name,
                                std::size_t max_bytes);
