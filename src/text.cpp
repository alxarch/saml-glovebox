#include "text.hpp"

bool is_white_space(char character) {
    return character == ' ' || character == '\t' || character == '\r' || character == '\n';
}

std::string copy_text(std::string_view text) {
    return std::string(text);
}

std::string_view trim(std::string_view text) {
    size_t start = 0;
    while (start < text.size() && is_white_space(text[start])) {
        start = start + 1;
    }
    size_t end = text.size();
    while (end > start && is_white_space(text[end - 1])) {
        end = end - 1;
    }
    return text.substr(start, end - start);
}

std::vector<std::string> split_words(std::string_view text) {
    std::vector<std::string> words;
    std::string word;
    for (char character : text) {
        if (!is_white_space(character)) {
            word += character;
        } else if (!word.empty()) {
            words.push_back(word);
            word.clear();
        }
    }
    if (!word.empty()) {
        words.push_back(word);
    }
    return words;
}

size_t text_characters(std::string_view text) {
    size_t count = 0;
    for (char character : text) {
        uint8_t byte = static_cast<uint8_t>(character);
        if ((byte & 0xC0) != 0x80) {
            count = count + 1;
        }
    }
    return count;
}

std::string hex_text(std::span<const uint8_t> bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (uint8_t byte : bytes) {
        text += digits[byte / 16];
        text += digits[byte % 16];
    }
    return text;
}

std::string bool_text(bool value) {
    if (value) {
        return "true";
    }
    return "false";
}

std::optional<bool> boolean_of(std::string_view text) {
    std::string_view value = trim(text);
    if (value == "true" || value == "1") {
        return true;
    }
    if (value == "false" || value == "0") {
        return false;
    }
    return std::nullopt;
}

std::string number_text(int64_t number) {
    return std::to_string(number);
}
