#include "files.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <span>

#include <openssl/evp.h>

#include "refusal.hpp"
#include "text.hpp"

std::string read_file(const std::filesystem::path &path, size_t max_bytes,
                      const std::string &what) {
    const std::string path_text = path.string();
    std::FILE *file = std::fopen(path.c_str(), "rb");
    if (file == nullptr) {
        throw StartError{what + " cannot be read: " + path_text};
    }
    std::string bytes;
    std::array<char, 65536> buffer = {};
    for (;;) {
        size_t count = std::fread(buffer.data(), 1, buffer.size(), file);
        bytes.append(buffer.data(), count);
        if (bytes.size() > max_bytes) {
            std::fclose(file);
            throw StartError{what + " is too large: " + path_text};
        }
        if (count < buffer.size() || std::feof(file) != 0 || std::ferror(file) != 0) {
            break;
        }
    }
    bool failed = std::ferror(file) != 0;
    std::fclose(file);
    if (failed) {
        throw StartError{what + " cannot be read: " + path_text};
    }
    return bytes;
}

// The digest of `bytes` with the algorithm `type`, as lowercase hexadecimal digits.
static std::string digest_hex(const std::string &bytes, const EVP_MD *type) {
    std::array<uint8_t, EVP_MAX_MD_SIZE> digest = {};
    uint32_t size = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), digest.data(), &size, type, nullptr) != 1) {
        throw StartError{"OpenSSL cannot make a digest"};
    }
    return hex_text(std::span(digest).first(size));
}

std::string sha256_hex(const std::string &bytes) {
    return digest_hex(bytes, EVP_sha256());
}

std::string sha1_hex(const std::string &bytes) {
    return digest_hex(bytes, EVP_sha1());
}

std::filesystem::path directory_of(const std::filesystem::path &path) {
    std::filesystem::path directory = path.parent_path();
    if (directory.empty()) {
        return ".";
    }
    return directory;
}

std::optional<std::string> sha256_fingerprint(std::string_view text) {
    std::string digits;
    const bool pairs = text.size() == 32 * 3 - 1;
    if (!pairs && text.size() != 64) {
        return std::nullopt;
    }
    for (size_t i = 0; i < text.size(); i++) {
        const char character = text[i];
        if (pairs && i % 3 == 2) {
            if (character != ':') {
                return std::nullopt;
            }
            continue;
        }
        if ((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
            digits += character;
        } else if (character >= 'A' && character <= 'F') {
            digits += static_cast<char>(character - 'A' + 'a');
        } else {
            return std::nullopt;
        }
    }
    return digits;
}

std::optional<std::string> name_beneath(const std::filesystem::path &folder,
                                        std::string_view path_text) {
    const std::filesystem::path path = path_text;
    std::error_code error;
    const std::filesystem::path base = std::filesystem::canonical(folder, error);
    if (error) {
        return std::nullopt;
    }
    const std::filesystem::path full = path.is_absolute() ? path : base / path;
    const std::filesystem::path resolved = std::filesystem::weakly_canonical(full, error);
    if (error) {
        return std::nullopt;
    }
    const std::filesystem::path name = resolved.lexically_relative(base);
    if (name.empty() || name == "." || *name.begin() == "..") {
        return std::nullopt;
    }
    return name.string();
}
