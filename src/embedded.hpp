// The files of the repository that the executable has as bytes (#embed): the JSON-RPC
// interface (openrpc.json) and the JSON Schema of the descriptor (descriptor.schema.json,
// SPECIFICATION.md, section 13.1). The compiler puts the files in the executable, so the
// executable and the files of the repository cannot be different.
#pragma once

#include <string_view>

// The bytes of openrpc.json, exactly as the file has them. They stay for the life of the
// process.
std::string_view openrpc_bytes();

// The bytes of descriptor.schema.json, exactly as the file has them. They stay for the life
// of the process. The executable does not read this schema to check a descriptor:
// src/json/descriptor.cpp states the same rules in code.
std::string_view descriptor_schema_bytes();
