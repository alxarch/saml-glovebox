#include "publish_common.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <set>

#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "files.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "refusal.hpp"
#include "runtime.hpp"
#include "text.hpp"
#include "times.hpp"
#include "json/publish.hpp"

// The pinned-certificate trust of a feed source, or nullptr for the configured mode.
const SignatureTrust *signature_trust(const Trust &trust) {
    return std::get_if<SignatureTrust>(&trust);
}

// The configured trust of a feed source, or nullptr for the pinned-certificate mode.
const ConfiguredTrust *configured_trust(const Trust &trust) {
    return std::get_if<ConfiguredTrust>(&trust);
}

static const size_t MAX_REQUEST_FILE_BYTES = size_t{16} * 1024 * 1024;

int32_t exit_code(ExitStatus status) {
    // The compiler stops if a status has no `case` here.
    switch (status) {
    case ExitStatus::OK:
        return 0;
    case ExitStatus::IO:
        return 1;
    case ExitStatus::INPUT:
        return 2;
    case ExitStatus::LOCKED:
        return 3;
    case ExitStatus::PARTIAL:
        return 4;
    case ExitStatus::REFUSED:
        return 5;
    }
    // Not reached: each value has its case. An enum class can hold a value with no name.
    return EXIT_UNEXPECTED;
}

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

bool is_sha256_hex(std::string_view text) {
    if (text.size() != 64) {
        return false;
    }
    for (char character : text) {
        bool digit = character >= '0' && character <= '9';
        bool letter = character >= 'a' && character <= 'f';
        if (!digit && !letter) {
            return false;
        }
    }
    return true;
}

const char *trust_mode_text(TrustMode mode) {
    switch (mode) {
    case TrustMode::SIGNATURE:
        return "signature";
    case TrustMode::CONFIGURED:
        return "configured";
    }
    return "signature";
}

std::optional<TrustMode> trust_mode_from_text(std::string_view text) {
    if (text == "signature") {
        return TrustMode::SIGNATURE;
    }
    if (text == "configured") {
        return TrustMode::CONFIGURED;
    }
    return std::nullopt;
}

TrustRecord trust_record(const FeedSource &source) {
    TrustRecord record = {.max_validity_seconds = source.max_validity.count()};
    const SignatureTrust *pinned = signature_trust(source.trust);
    if (pinned != nullptr) {
        record.mode = TrustMode::SIGNATURE;
        record.require_valid_until = pinned->require_valid_until;
        for (const Certificate &certificate : pinned->certificates) {
            record.certificate_sha256.push_back(certificate.sha256);
        }
        std::sort(record.certificate_sha256.begin(), record.certificate_sha256.end());
    } else {
        record.mode = TrustMode::CONFIGURED;
        record.require_valid_until = configured_trust(source.trust)->require_valid_until;
    }
    return record;
}

// ---- The request ----

// The checks of section 13.5.3 that the schema and the decoder cannot state.
static void check_request(const PublishRequest &request) {
    std::set<std::string> urls;
    for (const FeedSource &source : request.sources) {
        if (!urls.insert(source.url).second) {
            throw StartError{"the request has the source two times: " + source.url};
        }
        const SignatureTrust *pinned = signature_trust(source.trust);
        if (pinned == nullptr) {
            continue;
        }
        for (const Certificate &certificate : pinned->certificates) {
            if (!certificate_has_rsa_key(certificate, MIN_RSA_BITS) &&
                !certificate_suits_ecdh(certificate)) {
                throw StartError{"a certificate of a source has a key that is not permitted: " +
                                 source.url};
            }
        }
    }
    std::set<std::string> names;
    for (const Channel &channel : request.channels) {
        if (!names.insert(channel.name).second) {
            throw StartError{"the request has the channel two times: " + channel.name};
        }
        for (const ChannelSource &source : channel.sources) {
            if (!urls.contains(source.url)) {
                throw StartError{"a source of the channel " + channel.name +
                                 " is not in sources: " + source.url};
            }
        }
    }
    if (request.settings.republish_before >= request.settings.valid_for) {
        throw StartError{"republish_before_seconds is not smaller than valid_for_seconds"};
    }
}

PublishRequest load_request(const std::string &path) {
    std::string text = read_file(path, MAX_REQUEST_FILE_BYTES, "the request");
    PublishRequest request;
    try {
        request = json::decode_publish_request(text, path);
    } catch (const Refusal &refusal) {
        throw StartError{refusal.message};
    }
    check_request(request);
    return request;
}

const FeedSource &source_of(const PublishRequest &request, const std::string &url) {
    for (const FeedSource &source : request.sources) {
        if (source.url == url) {
            return source;
        }
    }
    throw StartError{"the request has no source with the URL " + url};
}

// ---- Times ----

std::string time_text(Time time) {
    return utc_seconds_text(time.time_since_epoch().count());
}

std::optional<Time> parse_time(std::string_view text) {
    std::optional<int64_t> seconds = parse_utc_time(text);
    if (!seconds.has_value()) {
        return std::nullopt;
    }
    return Time(Duration(seconds.value()));
}

std::string compact_time(Time time) {
    std::string text;
    for (char character : time_text(time)) {
        if (character != '-' && character != ':') {
            text += character;
        }
    }
    return text;
}

std::optional<Time> parse_compact_time(std::string_view text) {
    if (text.size() != 16 || text[8] != 'T' || text[15] != 'Z') {
        return std::nullopt;
    }
    std::string full = std::string(text.substr(0, 4)) + "-" + std::string(text.substr(4, 2)) + "-" +
                       std::string(text.substr(6, 2)) + "T" + std::string(text.substr(9, 2)) + ":" +
                       std::string(text.substr(11, 2)) + ":" + std::string(text.substr(13, 2)) +
                       "Z";
    return parse_time(full);
}

// ---- Files ----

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
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        return std::nullopt;
    }
    std::string bytes;
    std::string buffer(65536, '\0');
    for (;;) {
        file.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        std::streamsize count = file.gcount();
        bytes.append(buffer.data(), static_cast<size_t>(count));
        if (bytes.size() > max_bytes || file.bad()) {
            return std::nullopt;
        }
        if (file.eof()) {
            return bytes;
        }
    }
}

std::vector<std::string> list_directory(const std::string &path) {
    std::vector<std::string> names;
    DIR *directory = opendir(path.c_str());
    if (directory == nullptr) {
        return names;
    }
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
    std::sort(names.begin(), names.end());
    return names;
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
    for (const std::string &name : list_directory(path)) {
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

std::optional<std::string> file_sha256_hex(const std::string &path) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        return std::nullopt;
    }
    DigestContext digest(EVP_MD_CTX_new());
    if (digest == nullptr || EVP_DigestInit_ex(digest.get(), EVP_sha256(), nullptr) != 1) {
        return std::nullopt;
    }
    std::string buffer(size_t{1024} * 1024, '\0');
    for (;;) {
        file.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        size_t count = static_cast<size_t>(file.gcount());
        if (file.bad() || EVP_DigestUpdate(digest.get(), buffer.data(), count) != 1) {
            return std::nullopt;
        }
        if (file.eof()) {
            break;
        }
    }
    std::string value(EVP_MAX_MD_SIZE, '\0');
    uint32_t size = 0;
    if (EVP_DigestFinal_ex(digest.get(), reinterpret_cast<uint8_t *>(value.data()), &size) != 1) {
        return std::nullopt;
    }
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (size_t i = 0; i < size; i++) {
        uint8_t byte = static_cast<uint8_t>(value[i]);
        text += digits[byte / 16];
        text += digits[byte % 16];
    }
    return text;
}

// ---- Locks ----

// Opens the lock file `path`, made if necessary.
static FileDescriptor open_lock(const std::string &path) {
    FileDescriptor descriptor(open(path.c_str(), O_RDWR | O_CREAT, 0644));
    if (descriptor.value < 0) {
        throw_io("cannot open the lock", path);
    }
    return descriptor;
}

std::optional<FileDescriptor> try_lock_exclusive(const std::string &path) {
    FileDescriptor descriptor = open_lock(path);
    if (flock(descriptor.value, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK) {
            return std::nullopt;
        }
        throw_io("cannot lock", path);
    }
    return descriptor;
}

FileDescriptor lock_exclusive(const std::string &path) {
    FileDescriptor descriptor = open_lock(path);
    while (flock(descriptor.value, LOCK_EX) != 0) {
        if (errno != EINTR) {
            throw_io("cannot lock", path);
        }
    }
    return descriptor;
}

FileDescriptor lock_shared(const std::string &path) {
    FileDescriptor descriptor = open_lock(path);
    while (flock(descriptor.value, LOCK_SH) != 0) {
        if (errno != EINTR) {
            throw_io("cannot lock", path);
        }
    }
    return descriptor;
}

// ---- The Fil-C collector ----

void collect_garbage() {
    zgc_request_and_wait();
    zscavenge_synchronously();
}

int64_t peak_memory_kib() {
    struct rusage usage = {};
    getrusage(RUSAGE_SELF, &usage);
    return static_cast<int64_t>(usage.ru_maxrss);
}
