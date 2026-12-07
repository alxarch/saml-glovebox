// A list with a minimum and a maximum number of items: the type of a list of the descriptor
// model whose definition has minItems or maxItems (descriptor_model.hpp).
//
// The limits are part of the type, so src/json refuses a JSON array with a different number
// of items when it reads it. Items has no check: code that makes a list obeys the limits.
// Items is the one template of the project outside src/json (docs/code-style.md).
#pragma once

#include <cstddef>
#include <vector>

template <class Item, size_t Min, size_t Max> struct Items {
    static constexpr size_t min_items = Min;
    static constexpr size_t max_items = Max;
    std::vector<Item> items;
    bool operator==(const Items &other) const = default;
};
