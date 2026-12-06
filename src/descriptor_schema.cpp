#include "descriptor_schema.hpp"

// The JSON Schema of the descriptor, as the bytes of descriptor.schema.json. The compiler
// puts the file in the executable (#embed), so the executable and the schema of the
// repository cannot be different. The executable does not read this schema to check a
// descriptor: src/json/descriptor.cpp states the same rules in code.
static const char schema_bytes[] = {
#embed "../descriptor.schema.json"
};

std::string descriptor_schema_text() {
    return std::string(schema_bytes, sizeof(schema_bytes));
}
