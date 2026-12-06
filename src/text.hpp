// Small functions for text.
#pragma once

#include <string>
#include <string_view>
#include <vector>

// True for a white space character of XML: space, tab, carriage return, line feed.
bool is_white_space(char character);

// `text` without white space at its start and its end. The result is a view of `text`: it
// has no copy of the characters, and it is only valid while `text` is. The mark
// [[clang::lifetimebound]] tells the compiler this, so that it gives a warning for a view
// of a text that is gone at the end of the statement. std::string(trim(text)) is a copy.
std::string_view trim(std::string_view text [[clang::lifetimebound]]);

// A copy of the text of a view, as a std::string. For the end of a chain on an attribute
// value that goes into a result: `.transform(copy_text)`.
std::string copy_text(std::string_view text);

// The words of `text`: the parts with white space between them, in order. A text of only
// white space has no words.
std::vector<std::string> split_words(std::string_view text);
