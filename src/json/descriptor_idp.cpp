// The members of the descriptor of an identity provider: the read of the root object, and
// the write of its members (descriptor_parts.hpp).
#include "descriptor_parts.hpp"

namespace json {

// The member `role` of a root object that is not that of a service provider: the word
// "idp". descriptor.cpp reads each root object whose role is not "sp" as an identity
// provider, so this read refuses each other value of `role`.
static void expect_idp_role(yyjson_val *value, const std::string &context) {
    std::string role = read_string(value, context);
    if (role != "idp") {
        std::string message = "Literal does not support string '" + role +
                              "'. The following strings are supported: 'idp'.";
        // The message stops in front of the first NUL character of the role.
        throw FormProblem{context + message.substr(0, message.find('\0'))};
    }
}

IdpDescriptor read_idp_descriptor(yyjson_val *root) {
    // The root object has no context: the message of a problem starts with its member.
    const std::string context;
    IdpDescriptor idp;
    for (const auto &[name, member] : expect_object(root, context)) {
        if (name == "document" || name == "version" || name == "protocol") {
            // descriptor.cpp examined these members.
        } else if (name == "role") {
            expect_idp_role(member, member_context(context, name));
        } else if (name == "conforms_to") {
            idp.conforms_to = read_conforms_to(member, member_context(context, name));
        } else if (name == "entity_id") {
            idp.entity_id = read_entity_id(member, member_context(context, name));
        } else if (name == "want_authn_requests_signed") {
            idp.want_authn_requests_signed = read_bool(member, member_context(context, name));
        } else if (name == "keys") {
            idp.keys = read_keys(member, member_context(context, name));
        } else if (name == "single_sign_on_services") {
            idp.single_sign_on_services =
                read_single_sign_on_services(member, member_context(context, name));
        } else if (name == "single_logout_services") {
            idp.single_logout_services =
                read_single_logout_services(member, member_context(context, name));
        } else if (name == "name_id_formats") {
            idp.name_id_formats = read_name_id_formats(member, member_context(context, name));
        } else if (name == "ui_info") {
            idp.ui_info = read_ui_info(member, member_context(context, name));
        } else if (name == "attributes") {
            idp.attributes = read_attribute_declarations(member, member_context(context, name));
        } else if (name == "scopes") {
            idp.scopes = read_scopes(member, member_context(context, name));
        } else if (name == "disco_hints") {
            idp.disco_hints = read_disco_hints(member, member_context(context, name));
        } else if (name == "eidas") {
            idp.eidas = read_idp_eidas(member, member_context(context, name));
        } else if (name == "role_extensions") {
            idp.role_extensions = read_extensions(member, member_context(context, name));
        } else if (name == "organization") {
            idp.organization = read_organization(member, member_context(context, name));
        } else if (name == "contacts") {
            idp.contacts = read_contacts(member, member_context(context, name));
        } else if (name == "registration") {
            idp.registration = read_registration(member, member_context(context, name));
        } else if (name == "entity_attributes") {
            idp.entity_attributes = read_entity_attributes(member, member_context(context, name));
        } else if (name == "algorithm_support") {
            idp.algorithm_support = read_algorithm_support(member, member_context(context, name));
        } else if (name == "entity_extensions") {
            idp.entity_extensions = read_extensions(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(root, "role", context);
    expect_member(root, "conforms_to", context);
    expect_member(root, "entity_id", context);
    expect_member(root, "want_authn_requests_signed", context);
    expect_member(root, "keys", context);
    expect_member(root, "single_sign_on_services", context);
    return idp;
}

void put_idp_optional_members(yyjson_mut_doc *doc, yyjson_mut_val *object,
                              const IdpDescriptor &idp) {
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
    if (idp.role_extensions.has_value()) {
        put_list(doc, object, "role_extensions",
                 extensions_value(doc, idp.role_extensions.value()));
    }
    if (idp.organization.has_value()) {
        put_value(doc, object, "organization", organization_value(doc, idp.organization.value()));
    }
    if (idp.contacts.has_value()) {
        put_list(doc, object, "contacts", contacts_value(doc, idp.contacts.value()));
    }
    if (idp.registration.has_value()) {
        put_value(doc, object, "registration", registration_value(doc, idp.registration.value()));
    }
    if (idp.entity_attributes.has_value()) {
        put_list(doc, object, "entity_attributes",
                 entity_attributes_value(doc, idp.entity_attributes.value()));
    }
    if (idp.algorithm_support.has_value()) {
        put_value(doc, object, "algorithm_support",
                  algorithm_support_value(doc, idp.algorithm_support.value()));
    }
    if (idp.entity_extensions.has_value()) {
        put_list(doc, object, "entity_extensions",
                 extensions_value(doc, idp.entity_extensions.value()));
    }
}

void put_idp_descriptor(yyjson_mut_doc *doc, yyjson_mut_val *object, const IdpDescriptor &idp) {
    yyjson_mut_val *conforms_to = yyjson_mut_arr(doc);
    for (profiles::Profile profile : idp.conforms_to) {
        yyjson_mut_arr_append(conforms_to, text_value(doc, profiles::name(profile)));
    }
    // `conforms_to` has no limits in its type: a list with no item is written.
    put_value(doc, object, "conforms_to", conforms_to);
    put_text(doc, object, "entity_id", idp.entity_id.text);
    put_bool(doc, object, "want_authn_requests_signed", idp.want_authn_requests_signed);
    put_list(doc, object, "keys", keys_value(doc, idp.keys));
    put_list(doc, object, "single_sign_on_services",
             single_sign_on_services_value(doc, idp.single_sign_on_services));
    put_idp_optional_members(doc, object, idp);
}

} // namespace json
