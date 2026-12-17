// The result of metadata.describe. It is not in types.hpp because it has the structs of
// descriptor_model.hpp: a file that includes types.hpp does not compile again when a struct
// of the descriptor changes. Only the files that make, return or write this result include
// this header; types.hpp names it with a declaration.
#pragma once

#include "descriptor_model.hpp"
#include "types.hpp"

// The result of metadata.describe: the shape `MetadataDescription`. SPECIFICATION.md,
// section 9.8.
struct MetadataDescription {
    // The metadata file of the peer.
    MetadataInfo metadata;
    // The conformance claim of the peer role from the peer metadata rules.
    std::vector<profiles::Profile> conforms_to;
    // The content of the file for one role, with the names and the forms of the
    // descriptor. `conforms_to` and `keys` of the descriptor form are always empty: the
    // result has the top-level `conforms_to`. An endpoint list with no item is not in the
    // result.
    SamlDescriptor descriptor;
};
