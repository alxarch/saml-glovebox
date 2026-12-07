// The extension elements of the description of a metadata document, for
// content_metadata.cpp only.
#pragma once

#include <optional>
#include <vector>

#include "descriptor_model_extensions.hpp"
#include "types.hpp"
#include "xml/xml.hpp"

// The elements of md:Extensions `extensions` whose names are in `names`, with the same
// selection at each level: 32 at most. An element of a namespace that the model has a
// type for is not in the result, because the result has it as a typed member. Nothing if
// no element is selected.
std::optional<ExtensionList1> selected_extensions(xml::Node extensions,
                                                  const std::vector<ExtensionName> &names);
