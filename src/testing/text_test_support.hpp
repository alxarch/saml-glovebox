// The small text replacements that the C++ tests share.
#pragma once

#include <string>

std::string replace_once(std::string text, const std::string &from, const std::string &to);
std::string replace_all(std::string text, const std::string &from, const std::string &to);
