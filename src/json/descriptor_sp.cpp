// The members of the descriptor of a service provider: the read of the root object, and
// the write of its members (descriptor_parts.hpp).
#include "descriptor_parts.hpp"

namespace json {

SpDescriptor read_sp_descriptor(yyjson_val *root) {
    // The root object has no context: the message of a problem starts with its member.
    const std::string context;
    SpDescriptor sp;
    for (const auto &[name, member] : expect_object(root, context)) {
        if (name == "document" || name == "version" || name == "protocol" || name == "role") {
            // descriptor.cpp examined these members: the role is "sp".
        } else if (name == "conforms_to") {
            sp.conforms_to = read_conforms_to(member, member_context(context, name));
        } else if (name == "entity_id") {
            sp.entity_id = read_entity_id(member, member_context(context, name));
        } else if (name == "authn_requests_signed") {
            sp.authn_requests_signed = read_bool(member, member_context(context, name));
        } else if (name == "want_assertions_signed") {
            sp.want_assertions_signed = read_bool(member, member_context(context, name));
        } else if (name == "keys") {
            sp.keys = read_keys(member, member_context(context, name));
        } else if (name == "assertion_consumer_services") {
            sp.assertion_consumer_services =
                read_assertion_consumer_services(member, member_context(context, name));
        } else if (name == "single_logout_services") {
            sp.single_logout_services =
                read_single_logout_services(member, member_context(context, name));
        } else if (name == "name_id_formats") {
            sp.name_id_formats = read_name_id_formats(member, member_context(context, name));
        } else if (name == "ui_info") {
            sp.ui_info = read_ui_info(member, member_context(context, name));
        } else if (name == "attribute_consuming_services") {
            sp.attribute_consuming_services =
                read_attribute_consuming_services(member, member_context(context, name));
        } else if (name == "discovery_responses") {
            sp.discovery_responses =
                read_discovery_responses(member, member_context(context, name));
        } else if (name == "eidas") {
            sp.eidas = read_sp_eidas(member, member_context(context, name));
        } else if (name == "role_extensions") {
            sp.role_extensions = read_extensions(member, member_context(context, name));
        } else if (name == "organization") {
            sp.organization = read_organization(member, member_context(context, name));
        } else if (name == "contacts") {
            sp.contacts = read_contacts(member, member_context(context, name));
        } else if (name == "registration") {
            sp.registration = read_registration(member, member_context(context, name));
        } else if (name == "entity_attributes") {
            sp.entity_attributes = read_entity_attributes(member, member_context(context, name));
        } else if (name == "algorithm_support") {
            sp.algorithm_support = read_algorithm_support(member, member_context(context, name));
        } else if (name == "entity_extensions") {
            sp.entity_extensions = read_extensions(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(root, "conforms_to", context);
    expect_member(root, "entity_id", context);
    expect_member(root, "authn_requests_signed", context);
    expect_member(root, "want_assertions_signed", context);
    expect_member(root, "keys", context);
    expect_member(root, "assertion_consumer_services", context);
    return sp;
}

void put_sp_optional_members(yyjson_mut_doc *doc, yyjson_mut_val *object, const SpDescriptor &sp) {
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
    if (sp.role_extensions.has_value()) {
        put_list(doc, object, "role_extensions", extensions_value(doc, sp.role_extensions.value()));
    }
    if (sp.organization.has_value()) {
        put_value(doc, object, "organization", organization_value(doc, sp.organization.value()));
    }
    if (sp.contacts.has_value()) {
        put_list(doc, object, "contacts", contacts_value(doc, sp.contacts.value()));
    }
    if (sp.registration.has_value()) {
        put_value(doc, object, "registration", registration_value(doc, sp.registration.value()));
    }
    if (sp.entity_attributes.has_value()) {
        put_list(doc, object, "entity_attributes",
                 entity_attributes_value(doc, sp.entity_attributes.value()));
    }
    if (sp.algorithm_support.has_value()) {
        put_value(doc, object, "algorithm_support",
                  algorithm_support_value(doc, sp.algorithm_support.value()));
    }
    if (sp.entity_extensions.has_value()) {
        put_list(doc, object, "entity_extensions",
                 extensions_value(doc, sp.entity_extensions.value()));
    }
}

void put_sp_descriptor(yyjson_mut_doc *doc, yyjson_mut_val *object, const SpDescriptor &sp) {
    yyjson_mut_val *conforms_to = yyjson_mut_arr(doc);
    for (profiles::Profile profile : sp.conforms_to) {
        yyjson_mut_arr_append(conforms_to, text_value(doc, profiles::name(profile)));
    }
    // `conforms_to` has no limits in its type: a list with no item is written.
    put_value(doc, object, "conforms_to", conforms_to);
    put_text(doc, object, "entity_id", sp.entity_id.text);
    put_bool(doc, object, "authn_requests_signed", sp.authn_requests_signed);
    put_bool(doc, object, "want_assertions_signed", sp.want_assertions_signed);
    put_list(doc, object, "keys", keys_value(doc, sp.keys));
    put_value(doc, object, "assertion_consumer_services",
              assertion_consumer_services_value(doc, sp.assertion_consumer_services));
    put_sp_optional_members(doc, object, sp);
}

} // namespace json
