#include "files.hpp"

#include <array>
#include <cstdint>
#include <cstdio>

#include <openssl/evp.h>

#include "refusal.hpp"

std::string read_file(const std::string &path, size_t max_bytes, const std::string &what) {
    std::FILE *file = std::fopen(path.c_str(), "rb");
    if (file == nullptr) {
        throw StartError{what + " cannot be read: " + path};
    }
    std::string bytes;
    std::array<char, 65536> buffer = {};
    for (;;) {
        size_t count = std::fread(buffer.data(), 1, buffer.size(), file);
        bytes.append(buffer.data(), count);
        if (bytes.size() > max_bytes) {
            std::fclose(file);
            throw StartError{what + " is too large: " + path};
        }
        if (count < buffer.size() || std::feof(file) != 0 || std::ferror(file) != 0) {
            break;
        }
    }
    bool failed = std::ferror(file) != 0;
    std::fclose(file);
    if (failed) {
        throw StartError{what + " cannot be read: " + path};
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
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (uint32_t i = 0; i < size; i++) {
        text += digits[digest[i] / 16];
        text += digits[digest[i] % 16];
    }
    return text;
}

std::string sha256_hex(const std::string &bytes) {
    return digest_hex(bytes, EVP_sha256());
}

std::string sha1_hex(const std::string &bytes) {
    return digest_hex(bytes, EVP_sha1());
}

std::string directory_of(const std::string &path) {
    size_t slash = path.rfind('/');
    if (slash == std::string::npos) {
        return ".";
    }
    if (slash == 0) {
        return "/";
    }
    return path.substr(0, slash);
}
