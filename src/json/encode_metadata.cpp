// The result of metadata.describe (encode.hpp). The result has the structs of
// descriptor_model.hpp, so this function is in a file of its own: the other files of the
// results do not compile again when a struct of the descriptor changes.
//
// The projection of the descriptor has the names and the forms of the descriptor, and the
// write functions of descriptor_parts.hpp write it. It has no `document`, `version`,
// `protocol`, `conforms_to` and `keys`, and a list with no item is not written (put_list).
// An endpoint list with no item is not in the result, so `assertion_consumer_services` is
// not written when it has no endpoint.
#include <string>

#include "../metadata_description.hpp"
#include "descriptor_parts.hpp"
#include "encode.hpp"
#include "results.hpp"

namespace json {

// The shape `MetadataDescription`: the metadata file, then the members of the projection.
std::string encode_metadata_description(const std::string &id,
                                        const MetadataDescription &description) {
    MutDoc doc = new_document();
    yyjson_mut_val *result = yyjson_mut_obj(doc.get());
    put_value(doc.get(), result, "metadata", metadata_use_value(doc.get(), description.metadata));
    yyjson_mut_val *conforms_to = yyjson_mut_arr(doc.get());
    for (profiles::Profile profile : description.conforms_to) {
        yyjson_mut_arr_append(conforms_to, text_value(doc.get(), profiles::name(profile)));
    }
    put_value(doc.get(), result, "conforms_to", conforms_to);
    const SamlForm &form = description.descriptor.form;
    switch (role_of(form)) {
    case SpDescriptor::role: {
        const SpDescriptor &sp = std::get<SpDescriptor>(form);
        put_text(doc.get(), result, "role", "sp");
        put_text(doc.get(), result, "entity_id", sp.entity_id.text);
        put_bool(doc.get(), result, "authn_requests_signed", sp.authn_requests_signed);
        put_bool(doc.get(), result, "want_assertions_signed", sp.want_assertions_signed);
        if (!sp.assertion_consumer_services.endpoints.items.empty()) {
            put_value(doc.get(), result, "assertion_consumer_services",
                      assertion_consumer_services_value(doc.get(), sp.assertion_consumer_services));
        }
        put_sp_optional_members(doc.get(), result, sp);
        break;
    }
    case IdpDescriptor::role: {
        const IdpDescriptor &idp = std::get<IdpDescriptor>(form);
        put_text(doc.get(), result, "role", "idp");
        put_text(doc.get(), result, "entity_id", idp.entity_id.text);
        put_bool(doc.get(), result, "want_authn_requests_signed", idp.want_authn_requests_signed);
        put_list(doc.get(), result, "single_sign_on_services",
                 single_sign_on_services_value(doc.get(), idp.single_sign_on_services));
        put_idp_optional_members(doc.get(), result, idp);
        break;
    }
    }
    return result_response(doc.get(), id, result);
}

} // namespace json
