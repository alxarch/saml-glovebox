#include "embedded.hpp"

// Only this file has #embed. The Makefile compiles it with no compiler launcher, because
// ccache does not read the files of #embed.

static const char openrpc_file[] = {
#embed "../openrpc.json"
};

static const char descriptor_schema_file[] = {
#embed "../descriptor.schema.json"
};

static const char settings_schema_file[] = {
#embed "../settings.schema.json"
};

std::string_view openrpc_bytes() {
    return {openrpc_file, sizeof(openrpc_file)};
}

std::string_view descriptor_schema_bytes() {
    return {descriptor_schema_file, sizeof(descriptor_schema_file)};
}

std::string_view settings_schema_bytes() {
    return {settings_schema_file, sizeof(settings_schema_file)};
}
