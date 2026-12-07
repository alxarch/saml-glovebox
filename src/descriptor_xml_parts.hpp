// The parts of the writer of the descriptor that more than one of its files uses, for
// descriptor_xml.cpp, descriptor_xml_role.cpp and descriptor_xml_extensions.cpp only.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "descriptor_model.hpp"
#include "xml/names.hpp"
#include "xml/writer.hpp"

// ---- The shapes (descriptor_xml.cpp) ----

// The decimal text of a number.
std::string number_text(int64_t number);

// "true" or "false".
std::string bool_text(bool value);

// The text of an optional value of the model, or nothing.
std::optional<std::string> optional_text(const std::optional<Text> &value);
std::optional<std::string> optional_text(const std::optional<UtcTime> &value);
std::optional<std::string> optional_text(const std::optional<Uri> &value);
std::optional<std::string> optional_text(const std::optional<HttpUrl> &value);
std::optional<std::string> optional_text(const std::optional<Lang> &value);

// An element with the name `name`, with xml:lang and the text.
xml::Element localized_text_element(const xml::Name &name, const LocalizedText &text);

// An element with the name `name`, with xml:lang and the URL as its text.
xml::Element localized_url_element(const xml::Name &name, const LocalizedUrl &url);

// isDefault="true" for the default item of an indexed list, and no attribute for the
// others (SAML Metadata 2.2.3).
std::optional<std::string> default_attribute(int64_t index, int64_t default_index);

// A saml:AttributeValue, with xsi:type for a typed value.
xml::Element attribute_value_element(const DescriptorAttributeValue &value);

// A saml:Attribute with its values.
xml::Element attribute_element(const Text &name, const std::optional<Uri> &name_format,
                               const std::optional<Text> &friendly_name,
                               const std::vector<DescriptorAttributeValue> &values);

// True if the element has a child element or content with names of the caller.
bool has_content(const xml::Element &element);

// ---- The extension elements (descriptor_xml_extensions.cpp) ----

// Adds each extension element with no type of `elements` to md:Extensions `extensions`.
void add_extensions(xml::Element &extensions,
                    const std::optional<std::vector<ExtensionElement1>> &elements);

// ---- The role descriptor (descriptor_xml_role.cpp) ----

// The role descriptor.
xml::Element role_element(const SamlForm &form);
