#include "embedded.hpp"

// This file has the #embed of the executed files. The Makefile compiles it with no
// compiler launcher, because ccache does not read the files of #embed. The test fixtures
// use #embed in signature_fixtures.cpp in the same way.

static const char openrpc_file[] = {
#embed "../openrpc.json"
};

static const char descriptor_schema_file[] = {
#embed "../descriptor.schema.json"
};

static const char settings_schema_file[] = {
#embed "../settings.schema.json"
};

static const char replay_v1_sql_file[] = {
#embed "../sql/replay/0001_replay.sql"
};

static const char entity_schema_file[] = {
#embed "../entity.schema.json"
};

static const char feed_methods_schema_file[] = {
#embed "../feed-methods.schema.json"
};

static const char publish_methods_schema_file[] = {
#embed "../publish-methods.schema.json"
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

std::string_view replay_v1_sql_bytes() {
    return {replay_v1_sql_file, sizeof(replay_v1_sql_file)};
}

std::string_view entity_schema_bytes() {
    return {entity_schema_file, sizeof(entity_schema_file)};
}

std::string_view feed_methods_schema_bytes() {
    return {feed_methods_schema_file, sizeof(feed_methods_schema_file)};
}

std::string_view publish_methods_schema_bytes() {
    return {publish_methods_schema_file, sizeof(publish_methods_schema_file)};
}
