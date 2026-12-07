// The extension elements with no type, four levels of them. A part of descriptor_model.hpp:
// the rules of the model are there.
#pragma once

#include <map>
#include <optional>
#include <string>
#include <variant>

#include "items.hpp"


// ---- The tags of the unions ----

// The tag `content` of an extension element of the levels 1 to 3.
enum class ExtensionContent {
    EMPTY,
    TEXT,
    ELEMENTS,
};

// The tag `content` of an extension element of the level 4. That level has no form with
// child elements, so a switch on it has no case that cannot occur.
enum class ExtensionLeafContent {
    EMPTY,
    TEXT,
};

// ---- The extension element with no type: four levels ----
//
// An element of md:Extensions that the descriptor has no member for. SPECIFICATION.md,
// section 13.1.4. The schema has one definition for each of the four levels, and the model
// has one union for each level: ExtensionElement1 is the level of the list, and
// ExtensionElement4 is the deepest level.

// The namespace of an extension element: an absolute URI of 1 to 2048 characters, and not a
// reserved namespace (descriptor_checks.cpp).
struct ExtensionNamespace {
    std::string text;
    bool operator==(const ExtensionNamespace &other) const = default;
};

// The local name of an extension element: [A-Za-z_][A-Za-z0-9._-]*, 1 to 256 characters.
struct ExtensionLocalName {
    std::string text;
    bool operator==(const ExtensionLocalName &other) const = default;
};

// The value of an attribute of an extension element: 0 to 4096 characters with no refused
// control character, and not the form of a QName with a prefix of the XML writer
// (descriptor_checks.cpp).
struct ExtensionValue {
    std::string text;
    bool operator==(const ExtensionValue &other) const = default;
};

// The text of an extension element: as an ExtensionValue, with 1 character at least.
struct ExtensionTextValue {
    std::string text;
    bool operator==(const ExtensionTextValue &other) const = default;
};

// The attributes of an extension element: the name of an attribute, its local name or
// "{namespace}local", and its value. 1 to 16 attributes, each name of its form
// (descriptor_checks.cpp).
using ExtensionAttributes = std::map<std::string, ExtensionValue>;

// An extension element of the levels 1 to 3 with no content.
struct ExtensionEmpty {
    static constexpr ExtensionContent content = ExtensionContent::EMPTY;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    bool operator==(const ExtensionEmpty &other) const = default;
};

// An extension element of the levels 1 to 3 with text and no child element.
struct ExtensionText {
    static constexpr ExtensionContent content = ExtensionContent::TEXT;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionTextValue text;
    bool operator==(const ExtensionText &other) const = default;
};

// An extension element of the level 4 with no content.
struct ExtensionLeafEmpty {
    static constexpr ExtensionLeafContent content = ExtensionLeafContent::EMPTY;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    bool operator==(const ExtensionLeafEmpty &other) const = default;
};

// An extension element of the level 4 with text.
struct ExtensionLeafText {
    static constexpr ExtensionLeafContent content = ExtensionLeafContent::TEXT;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionTextValue text;
    bool operator==(const ExtensionLeafText &other) const = default;
};

// An extension element of the level 4.
using ExtensionElement4 = std::variant<ExtensionLeafEmpty, ExtensionLeafText>;
inline ExtensionLeafContent content_of_4(const ExtensionElement4 &element) {
    return std::visit([](const auto &form) { return form.content; }, element);
}

// The extension elements of the level 4 in a parent element: 1 to 32.
using ExtensionList4 = Items<ExtensionElement4, 1, 32>;

// An extension element of the level 3 with child elements of the level 4.
struct ExtensionElements3 {
    static constexpr ExtensionContent content = ExtensionContent::ELEMENTS;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionList4 elements;
    bool operator==(const ExtensionElements3 &other) const = default;
};

// An extension element of the level 3.
using ExtensionElement3 = std::variant<ExtensionEmpty, ExtensionText, ExtensionElements3>;
inline ExtensionContent content_of_3(const ExtensionElement3 &element) {
    return std::visit([](const auto &form) { return form.content; }, element);
}

// The extension elements of the level 3 in a parent element: 1 to 32.
using ExtensionList3 = Items<ExtensionElement3, 1, 32>;

// An extension element of the level 2 with child elements of the level 3.
struct ExtensionElements2 {
    static constexpr ExtensionContent content = ExtensionContent::ELEMENTS;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionList3 elements;
    bool operator==(const ExtensionElements2 &other) const = default;
};

// An extension element of the level 2.
using ExtensionElement2 = std::variant<ExtensionEmpty, ExtensionText, ExtensionElements2>;
inline ExtensionContent content_of_2(const ExtensionElement2 &element) {
    return std::visit([](const auto &form) { return form.content; }, element);
}

// The extension elements of the level 2 in a parent element: 1 to 32.
using ExtensionList2 = Items<ExtensionElement2, 1, 32>;

// An extension element of the level 1 with child elements of the level 2.
struct ExtensionElements1 {
    static constexpr ExtensionContent content = ExtensionContent::ELEMENTS;
    ExtensionNamespace namespace_uri;
    ExtensionLocalName name;
    std::optional<ExtensionAttributes> attributes;
    ExtensionList2 elements;
    bool operator==(const ExtensionElements1 &other) const = default;
};

// An extension element of the level 1: an item of role_extensions or entity_extensions.
using ExtensionElement1 = std::variant<ExtensionEmpty, ExtensionText, ExtensionElements1>;
inline ExtensionContent content_of_1(const ExtensionElement1 &element) {
    return std::visit([](const auto &form) { return form.content; }, element);
}

// The definition `extensions`: 1 to 32 extension elements of the level 1.
using ExtensionList1 = Items<ExtensionElement1, 1, 32>;
