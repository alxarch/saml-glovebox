// Base64 text to bytes.
#pragma once

#include <optional>
#include <string>
#include <string_view>

// The bytes of standard base64 text. White space (space, tab, line feed, carriage return)
// is permitted at each place and is ignored. The function never throws. It returns
// nothing if the text is not correct base64: it is empty, it has a different character,
// its length without white space is not a multiple of 4, or it has padding at a wrong
// place. The caller gives the Refusal for its case.
std::optional<std::string> decode_base64(std::string_view text);

// The standard base64 text of `bytes`, with padding and with no white space.
std::string encode_base64(std::string_view bytes);
