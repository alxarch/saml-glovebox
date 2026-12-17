// entities/<sha1>.json of a manifest (entity_file.hpp). The file has the structs of
// descriptor_model.hpp, so this function is in a file of its own: the other files of
// `saml-glovebox publish` do not compile again when a struct of the descriptor changes.
//
// The members of the descriptor have the names and the forms of the descriptor, and the
// write functions of descriptor_parts.hpp write them. A list with no item is not in the
// file (put_list), and "idp" or "sp" is not in it for the role that EntityRoles does not
// have. The file has no extension element with no type: entity_facts reads none.
#include "entity_file.hpp"

#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "../entity_facts.hpp"
#include "../refusal.hpp"
#include "descriptor_parts.hpp"

namespace json {

// Adds the member `other_endpoints` at the end of `object`, if the role has such an
// endpoint.
static void put_other_endpoints(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                const std::vector<OtherEndpoint> &endpoints) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const OtherEndpoint &endpoint : endpoints) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, item, "kind", endpoint_kind_text(endpoint.kind));
        put_text(doc, item, "binding_uri", endpoint.binding_uri);
        put_text(doc, item, "location", endpoint.location);
    }
    put_list(doc, object, "other_endpoints", list);
}

// The member "idp" of the file: the members of the role of an identity provider.
static yyjson_mut_val *idp_role_value(yyjson_mut_doc *doc, const PublishedRole &role) {
    const IdpDescriptor &idp = std::get<IdpDescriptor>(role.descriptor.form);
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_list(doc, object, "single_sign_on_services",
             single_sign_on_services_value(doc, idp.single_sign_on_services));
    if (idp.single_logout_services.has_value()) {
        put_list(doc, object, "single_logout_services",
                 single_logout_services_value(doc, idp.single_logout_services.value()));
    }
    if (idp.name_id_formats.has_value()) {
        put_list(doc, object, "name_id_formats",
                 name_id_formats_value(doc, idp.name_id_formats.value()));
    }
    if (idp.ui_info.has_value()) {
        put_value(doc, object, "ui_info", ui_info_value(doc, idp.ui_info.value()));
    }
    if (idp.attributes.has_value()) {
        put_list(doc, object, "attributes",
                 attribute_declarations_value(doc, idp.attributes.value()));
    }
    if (idp.scopes.has_value()) {
        put_list(doc, object, "scopes", scopes_value(doc, idp.scopes.value()));
    }
    if (idp.disco_hints.has_value()) {
        put_value(doc, object, "disco_hints", disco_hints_value(doc, idp.disco_hints.value()));
    }
    if (idp.eidas.has_value()) {
        put_value(doc, object, "eidas", idp_eidas_value(doc, idp.eidas.value()));
    }
    put_other_endpoints(doc, object, role.other_endpoints);
    return object;
}

// The member "sp" of the file: the members of the role of a service provider.
static yyjson_mut_val *sp_role_value(yyjson_mut_doc *doc, const PublishedRole &role) {
    const SpDescriptor &sp = std::get<SpDescriptor>(role.descriptor.form);
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    // The object of the services is only there with an endpoint.
    if (!sp.assertion_consumer_services.endpoints.items.empty()) {
        put_value(doc, object, "assertion_consumer_services",
                  assertion_consumer_services_value(doc, sp.assertion_consumer_services));
    }
    if (sp.single_logout_services.has_value()) {
        put_list(doc, object, "single_logout_services",
                 single_logout_services_value(doc, sp.single_logout_services.value()));
    }
    if (sp.name_id_formats.has_value()) {
        put_list(doc, object, "name_id_formats",
                 name_id_formats_value(doc, sp.name_id_formats.value()));
    }
    if (sp.ui_info.has_value()) {
        put_value(doc, object, "ui_info", ui_info_value(doc, sp.ui_info.value()));
    }
    if (sp.attribute_consuming_services.has_value()) {
        put_value(doc, object, "attribute_consuming_services",
                  attribute_consuming_services_value(doc, sp.attribute_consuming_services.value()));
    }
    if (sp.discovery_responses.has_value()) {
        put_value(doc, object, "discovery_responses",
                  discovery_responses_value(doc, sp.discovery_responses.value()));
    }
    if (sp.eidas.has_value()) {
        put_value(doc, object, "eidas", sp_eidas_value(doc, sp.eidas.value()));
    }
    put_other_endpoints(doc, object, role.other_endpoints);
    return object;
}

// The members of the entity level are the same in the descriptors of the two roles: the
// file has those of the first role of EntityRoles.
std::string encode_entity_file(const EntityFacts &facts) {
    const PublishedRole *idp = nullptr;
    const PublishedRole *sp = nullptr;
    // One branch for each case of EntityRoles.
    if (const EntityIdpOnly *only_idp = std::get_if<EntityIdpOnly>(&facts.roles)) {
        idp = &only_idp->idp;
    } else if (const EntitySpOnly *only_sp = std::get_if<EntitySpOnly>(&facts.roles)) {
        sp = &only_sp->sp;
    } else {
        const EntityIdpAndSp &both = std::get<EntityIdpAndSp>(facts.roles);
        idp = &both.idp;
        sp = &both.sp;
    }
    const PublishedRole *first = idp;
    if (first == nullptr) {
        first = sp;
    }
    const SamlForm &form = first->descriptor.form;
    MutDoc doc = new_document();
    yyjson_mut_val *file = yyjson_mut_obj(doc.get());
    put_integer(doc.get(), file, "version", ENTITY_FILE_VERSION);
    // The protocol of the entity: EntityFacts is a SAML entity.
    put_text(doc.get(), file, "protocol", "saml");
    put_text(doc.get(), file, "entity_id", entity_id_of(form));
    const std::optional<Organization> &organization = organization_of(form);
    if (organization.has_value()) {
        put_value(doc.get(), file, "organization",
                  organization_value(doc.get(), organization.value()));
    }
    const std::optional<Contacts> &contacts = contacts_of(form);
    if (contacts.has_value()) {
        put_list(doc.get(), file, "contacts", contacts_value(doc.get(), contacts.value()));
    }
    const std::optional<Registration> &registration = registration_of(form);
    if (registration.has_value()) {
        put_value(doc.get(), file, "registration",
                  registration_value(doc.get(), registration.value()));
    }
    const std::optional<EntityAttributes> &attributes = entity_attributes_of(form);
    if (attributes.has_value()) {
        put_list(doc.get(), file, "entity_attributes",
                 entity_attributes_value(doc.get(), attributes.value()));
    }
    const std::optional<AlgorithmSupport> &algorithms = algorithm_support_of(form);
    if (algorithms.has_value()) {
        put_value(doc.get(), file, "algorithm_support",
                  algorithm_support_value(doc.get(), algorithms.value()));
    }
    if (idp != nullptr) {
        put_value(doc.get(), file, "idp", idp_role_value(doc.get(), *idp));
    }
    if (sp != nullptr) {
        put_value(doc.get(), file, "sp", sp_role_value(doc.get(), *sp));
    }
    std::optional<std::string> text = write_document(doc.get(), file);
    if (!text.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::JSON,
            .message = "a JSON file cannot be written",
        };
    }
    return text.value() + "\n";
}

} // namespace json
