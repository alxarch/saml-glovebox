// The JSON Schema of the descriptor of the local entity. SPECIFICATION.md, section 13.1.
// The file is at the project root, and the executable has its bytes (#embed), as it has
// openrpc.json.
#pragma once

#include <string>

// The bytes of descriptor.schema.json, exactly as the file has them.
std::string descriptor_schema_text();
