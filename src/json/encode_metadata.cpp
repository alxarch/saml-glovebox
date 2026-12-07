// The JSON of the result of metadata.describe (encode.hpp). The result has the structs of
// descriptor_model.hpp, so this function is in a file of its own: encode.cpp does not
// compile again when a struct of the descriptor changes.
#include "encode.hpp"

#include "../metadata_description.hpp"
#include "descriptor_members.hpp"

namespace json {

yyjson_mut_val *encode_metadata_description(yyjson_mut_doc *doc,
                                            const MetadataDescription &description) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_val(doc, object, "metadata", encode_metadata_use(doc, description.metadata));
    put_saml_descriptor_members(doc, object, description.descriptor);
    return object;
}

} // namespace json
