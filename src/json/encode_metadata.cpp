// The JSON of the result of metadata.describe (encode.hpp). The result has the structs of
// descriptor_model.hpp, so this function is in a file of its own: encode.cpp does not
// compile again when a struct of the descriptor changes.
#include "encode.hpp"

#include "../handles.hpp"
#include "../metadata_description.hpp"
#include "descriptor_members.hpp"

namespace json {

std::string encode_metadata_description(const std::string &id,
                                        const MetadataDescription &description) {
    JsonMutDoc doc(yyjson_mut_doc_new(nullptr));
    yyjson_mut_val *object = yyjson_mut_obj(doc.get());
    yyjson_mut_obj_add_val(doc.get(), object, "metadata",
                           encode_metadata_use(doc.get(), description.metadata));
    put_saml_descriptor_members(doc.get(), object, description.descriptor);
    return encode_result_value(id, doc.get(), object);
}

} // namespace json
