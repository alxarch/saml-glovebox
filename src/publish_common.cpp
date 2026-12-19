#include "publish_common.hpp"

#include "descriptor_forms.hpp"
#include "files.hpp"
#include "text.hpp"

// The longest logo URL, and the longest data URL, of logo_path_text.
static const size_t MAX_LOGO_URL_BYTES = 2048;
static const size_t MAX_LOGO_DATA_URL_BYTES = size_t{1536} * 1024;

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
    if (text.size() <= MAX_LOGO_URL_BYTES && is_http_url(text)) {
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
