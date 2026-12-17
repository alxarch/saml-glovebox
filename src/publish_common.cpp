#include "publish_common.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "files.hpp"
#include "handles.hpp"
#include "refusal.hpp"
#include "text.hpp"

// The longest logo URL, and the longest data URL (section 13.5.14).
static const size_t MAX_LOGO_URL_BYTES = 2048;
static const size_t MAX_LOGO_DATA_URL_BYTES = size_t{1536} * 1024;

// True if `text` is an http or https URL with a host part and no white space or control
// character, of at most MAX_LOGO_URL_BYTES.
static bool is_logo_url(std::string_view text) {
    bool https = text.starts_with("https://") && text.size() > 8;
    bool http = text.starts_with("http://") && text.size() > 7;
    if (!(https || http) || text.size() > MAX_LOGO_URL_BYTES) {
        return false;
    }
    for (char character : text) {
        if (static_cast<uint8_t>(character) <= 0x20 || static_cast<uint8_t>(character) == 0x7f) {
            return false;
        }
    }
    return true;
}

// True if `type` is an image type that a data URL of a logo can have.
static bool is_logo_image_type(std::string_view type) {
    return type == "image/png" || type == "image/jpeg" || type == "image/gif" ||
           type == "image/webp" || type == "image/svg+xml" || type == "image/x-icon" ||
           type == "image/vnd.microsoft.icon";
}

// True for a character of base64 text: A to Z, a to z, 0 to 9, "+", "/" and "=".
static bool is_base64_character(char character) {
    bool upper = character >= 'A' && character <= 'Z';
    bool lower = character >= 'a' && character <= 'z';
    bool digit = character >= '0' && character <= '9';
    return upper || lower || digit || character == '+' || character == '/' || character == '=';
}

std::optional<std::string> logo_path_text(std::string_view text) {
    if (is_logo_url(text)) {
        return std::string(text);
    }
    if (!text.starts_with("data:") || text.size() > MAX_LOGO_DATA_URL_BYTES) {
        return std::nullopt;
    }
    size_t comma = text.find(',');
    if (comma == std::string_view::npos) {
        return std::nullopt;
    }
    std::string_view header = text.substr(5, comma - 5);
    if (!header.ends_with(";base64") || !is_logo_image_type(header.substr(0, header.size() - 7))) {
        return std::nullopt;
    }
    std::string result(text.substr(0, comma + 1));
    size_t data_start = result.size();
    for (char character : text.substr(comma + 1)) {
        if (is_white_space(character)) {
            continue;
        }
        if (!is_base64_character(character)) {
            return std::nullopt;
        }
        result += character;
    }
    // A data URL with no data has no image.
    if (result.size() == data_start) {
        return std::nullopt;
    }
    return result;
}

std::string logo_path(const std::string &text) {
    return sha256_hex(text) + ".png";
}

std::string join(const std::string &directory, const std::string &name) {
    return directory + "/" + name;
}

bool is_directory(const std::string &path) {
    struct stat status = {};
    return stat(path.c_str(), &status) == 0 && S_ISDIR(status.st_mode);
}

bool path_exists(const std::string &path) {
    struct stat status = {};
    return lstat(path.c_str(), &status) == 0;
}

std::optional<std::string> read_limited(const std::string &path, size_t max_bytes) {
    FileDescriptor file(open(path.c_str(), O_RDONLY));
    if (file.value < 0) {
        return std::nullopt;
    }
    std::string bytes;
    std::string buffer(65536, '\0');
    for (;;) {
        ssize_t count = 0;
        do {
            count = ::read(file.value, buffer.data(), buffer.size());
        } while (count < 0 && errno == EINTR);
        if (count < 0) {
            return std::nullopt;
        }
        if (count == 0) {
            return bytes;
        }
        bytes.append(buffer.data(), static_cast<size_t>(count));
        if (bytes.size() > max_bytes) {
            return std::nullopt;
        }
    }
}

// Throws the internal error "io" with the cause of errno.
static void throw_io(const std::string &what, const std::string &path) {
    throw Refusal{
        .reason = ErrorReason::INTERNAL_ERROR,
        .detail = ErrorDetail::IO,
        .message = what + " " + path + ": " + std::string(std::strerror(errno)),
    };
}

void make_directory(const std::string &path) {
    if (mkdir(path.c_str(), 0755) != 0 && errno != EEXIST) {
        throw_io("cannot make the directory", path);
    }
}

void sync_directory(const std::string &path) {
    FileDescriptor descriptor(open(path.c_str(), O_RDONLY | O_DIRECTORY));
    if (descriptor.value < 0) {
        throw_io("cannot open the directory", path);
    }
    if (fsync(descriptor.value) != 0) {
        throw_io("cannot sync the directory", path);
    }
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
void write_new_file(const std::string &path, const std::string &bytes) {
    FileDescriptor descriptor(open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644));
    if (descriptor.value < 0) {
        throw_io("cannot make the file", path);
    }
    size_t written = 0;
    while (written < bytes.size()) {
        ssize_t count = write(descriptor.value, bytes.data() + written, bytes.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            throw_io("cannot write the file", path);
        }
        written = written + static_cast<size_t>(count);
    }
    if (fsync(descriptor.value) != 0) {
        throw_io("cannot sync the file", path);
    }
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
void write_file_atomically(const std::string &directory, const std::string &name,
                           const std::string &bytes) {
    std::string temporary = join(directory, "." + name + "." + std::to_string(getpid()) + ".tmp");
    unlink(temporary.c_str());
    write_new_file(temporary, bytes);
    if (rename(temporary.c_str(), join(directory, name).c_str()) != 0) {
        unlink(temporary.c_str());
        throw_io("cannot rename the file", temporary);
    }
}

void remove_tree(const std::string &path) {
    DIR *directory = opendir(path.c_str());
    if (directory == nullptr) {
        return;
    }
    std::vector<std::string> names;
    for (;;) {
        struct dirent *entry = readdir(directory);
        if (entry == nullptr) {
            break;
        }
        std::string name = entry->d_name;
        if (name != "." && name != "..") {
            names.push_back(name);
        }
    }
    closedir(directory);
    for (const std::string &name : names) {
        std::string child = join(path, name);
        struct stat status = {};
        if (lstat(child.c_str(), &status) == 0 && S_ISDIR(status.st_mode)) {
            remove_tree(child);
        } else {
            unlink(child.c_str());
        }
    }
    rmdir(path.c_str());
}

void rename_path(const std::string &from, const std::string &to) {
    if (rename(from.c_str(), to.c_str()) != 0) {
        throw_io("cannot rename", from);
    }
}
