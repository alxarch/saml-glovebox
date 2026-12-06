// The two small types that let a `for` loop go through the child elements of an XML
// element, as an iterator in Go or Rust does. Node::children() of xml.hpp uses them. This
// file and handles.hpp are the places with unusual C++: the rest of the code only writes
//
//     for (Node child : parent.children()) { ... }
//
// How C++ runs such a loop: it calls begin() and end() on the value after the colon, and
// then, for each step, compares the two positions (operator!=), reads the item
// (operator*), and moves to the next item (operator++).
#pragma once

#include <libxml/tree.h>

namespace xml {

// A position in the child elements of one parent.
struct ChildPosition {
    // The element at this position, or nullptr at the end.
    xmlNode *element = nullptr;
    // The element after it, found before the body of the loop runs: the body can remove
    // or replace `element`.
    xmlNode *next = nullptr;

    xmlNode *operator*() const;
    ChildPosition &operator++();
    bool operator!=(const ChildPosition &other) const;
};

// The child elements of one parent. `parent` is nullptr for MISSING, which has none.
struct ChildElements {
    xmlNode *parent = nullptr;

    ChildPosition begin() const;
    ChildPosition end() const;
};

} // namespace xml
