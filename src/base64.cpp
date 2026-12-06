#include "base64.hpp"

#include <cstdint>
#include <openssl/evp.h>

std::optional<std::string> decode_base64(std::string_view text) {
    // The text without white space.
    std::string clean;
    clean.reserve(text.size());
    for (char character : text) {
        if (character != ' ' && character != '\t' && character != '\r' && character != '\n') {
            clean += character;
        }
    }
    if (clean.empty() || clean.size() % 4 != 0) {
        return std::nullopt;
    }

    size_t padding = 0;
    for (size_t i = 0; i < clean.size(); i++) {
        char character = clean[i];
        bool letter =
            (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z');
        bool digit = character >= '0' && character <= '9';
        if (character == '=') {
            // Padding is only at the end: one or two characters.
            padding = padding + 1;
            if (i < clean.size() - 2) {
                return std::nullopt;
            }
        } else if (padding > 0 || !(letter || digit || character == '+' || character == '/')) {
            return std::nullopt;
        }
    }

    std::string decoded(clean.size() / 4 * 3, '\0');
    int32_t size = EVP_DecodeBlock(reinterpret_cast<uint8_t *>(decoded.data()),
                                   reinterpret_cast<const uint8_t *>(clean.data()),
                                   static_cast<int32_t>(clean.size()));
    if (size < 0) {
        return std::nullopt;
    }
    // EVP_DecodeBlock counts the padding as bytes.
    decoded.resize(static_cast<size_t>(size) - padding);
    return decoded;
}

std::string encode_base64(std::string_view bytes) {
    std::string encoded((bytes.size() + 2) / 3 * 4 + 1, '\0');
    int32_t size = EVP_EncodeBlock(reinterpret_cast<uint8_t *>(encoded.data()),
                                   reinterpret_cast<const uint8_t *>(bytes.data()),
                                   static_cast<int32_t>(bytes.size()));
    encoded.resize(static_cast<size_t>(size));
    return encoded;
}
