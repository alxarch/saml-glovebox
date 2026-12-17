// The files of the repository that the executable has as bytes (#embed): the JSON-RPC
// interface (openrpc.json), the JSON Schema of the descriptor (descriptor.schema.json,
// SPECIFICATION.md, section 13.1), the JSON Schema of the settings file
// (settings.schema.json, section 13.3), the SQL of the replay gate
// (sql/replay/0001_replay.sql, section 6.6) and the JSON Schema of the request of `saml-glovebox
// publish` (publish-request.schema.json, section 13.5.3). The compiler puts the files in the
// executable, so the executable and the files of the repository cannot be different.
#pragma once

#include <string_view>

// The bytes of openrpc.json, exactly as the file has them. They stay for the life of the
// process.
std::string_view openrpc_bytes();

// The bytes of descriptor.schema.json, exactly as the file has them. They stay for the life
// of the process. The executable does not read this schema to check a descriptor:
// src/json/descriptor.cpp states the same rules in code.
std::string_view descriptor_schema_bytes();

// The bytes of settings.schema.json, exactly as the file has them, for `saml-glovebox
// --settings-schema`. They stay for the life of the process. The table of the settings
// (settings.cpp) states the same fields; a test compares the two.
std::string_view settings_schema_bytes();

// The bytes of sql/replay/0001_replay.sql, exactly as the file has them, for `saml-glovebox
// sql migrations` (migrations.cpp). They stay for the life of the process.
std::string_view replay_v1_sql_bytes();

// The bytes of publish-request.schema.json, exactly as the file has them, for `saml-glovebox
// publish schema`. They stay for the life of the process.
std::string_view publish_request_schema_bytes();

// The parameter schemas of the metadata and publish modes.
std::string_view metadata_methods_schema_bytes();
std::string_view publish_methods_schema_bytes();
