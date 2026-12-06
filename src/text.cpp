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
