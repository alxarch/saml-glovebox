// The role modes of the executable: the capability context of one process
// (SPECIFICATION.md, sections 4 and 5).
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

enum class Mode : uint8_t {
    // The local service provider.
    SP,
    // The local identity provider.
    IDP,
    // Peer metadata lookup and feed verification. The mode has no private key.
    METADATA,
    // Descriptor signing. The mode has a publisher key and certificate.
    PUBLISH,
    // The internal context of the C++ tests: all methods, with no mode allowlist.
    LEGACY,
};

// The word of a mode: "sp".
std::string_view mode_text(Mode mode);

// True if the mode allowlist has `method`. `self_metadata` is true if the setting
// self_metadata.valid_for_seconds is set: only then do the sp and idp modes have
// metadata.sign. The request loop, rpc.discover and process.describe use this one table.
bool mode_has_method(Mode mode, std::string_view method, bool self_metadata);

// The methods of the mode, in the order of the mode table. `self_metadata` adds
// metadata.sign to the sp and idp modes.
std::vector<std::string> mode_method_names(Mode mode, bool self_metadata);
