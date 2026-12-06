// The forms of the texts of the descriptor: the patterns of the definitions of
// descriptor.schema.json as functions. The decoder of the descriptor (json/descriptor.cpp)
// refuses a text that does not have its form. The description of the metadata of a peer
// (content.cpp, metadata.describe) leaves such a text out. So the two readers use one rule.
#pragma once

#include <cstddef>
#include <string_view>

// The characters of a text that the schema counts: the code points of UTF-8, not the bytes.
size_t character_count(std::string_view text);

// True if the text has `maximum` bytes at most and no U+FFFE or U+FFFF
// (descriptor-TEXT-01 and descriptor-TEXT-02).
bool is_xml_text_within(std::string_view text, size_t maximum);

// The definition `text`: no refused control character, and no space, tab, carriage return
// or line feed at the start or at the end. An empty text agrees.
bool is_text(std::string_view text);

// One character at least, and no character of U+0000 to U+0020 and U+007F.
bool is_token(std::string_view text);

// The definitions `uri` and `entity_id`: a scheme, ":", and a token.
bool is_uri(std::string_view text);

// The definition `http_url`: "http://" or "https://", and a token.
bool is_http_url(std::string_view text);

// "mailto:" and a token.
bool is_mailto(std::string_view text);

// The definition `lang`: [A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*.
bool is_lang(std::string_view text);

// The definition `utc_time`: "2026-12-06T10:00:00Z".
bool is_utc_time(std::string_view text);

// The base64 text of DER bytes, with no white space.
bool is_der_base64(std::string_view text);

// The URL of a logo: an http or https URL, or a data URL of a PNG, JPEG, GIF or WebP image.
bool is_logo_url(std::string_view text);

// A keyword of mdui:Keywords in the JSON: parts with no white space and no "+", with one
// space between two parts.
bool is_keyword(std::string_view text);

// The definition `extension_name`: [A-Za-z_][A-Za-z0-9._-]*.
bool is_extension_name(std::string_view text);

// True for a namespace that an extension element and its attributes cannot have.
// SPECIFICATION.md, section 13.1.4.
bool is_reserved_namespace(std::string_view uri);

// The definition `extension_value`: no refused control character, and not the form of a
// QName with a prefix of the XML writer, with or without white space around it.
bool is_extension_value(std::string_view text);

// The name of an attribute of an extension element: the local name, or "{namespace}local"
// with a namespace that is not reserved, or the name of xml:lang.
bool is_extension_attribute_name(std::string_view text);
