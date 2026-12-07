// The result of metadata.describe (encode.hpp). The result has the structs of
// descriptor_model.hpp, so this function is in a file of its own: the other files of the
// results do not compile again when a struct of the descriptor changes.
//
// The projection of the descriptor has the names and the forms of the descriptor, and the
// parts of descriptor_reflect.hpp write it. It has no `document`, `version`, `protocol`,
// `conforms_to` and `keys`, and a list with no item is not written (ListPart). An
// endpoint list with no item is not in the result, so `assertion_consumer_services` is not
// written when it has no endpoint.
#include <optional>

#include "../metadata_description.hpp"
#include "descriptor_reflect.hpp"
#include "encode.hpp"
#include "results_reflect.hpp"

namespace json {

struct SpProjectionJson {
    rfl::Literal<"sp"> role;
    EntityId entity_id;
    bool authn_requests_signed = false;
    bool want_assertions_signed = false;
    std::optional<AssertionConsumerServices> assertion_consumer_services;
    std::optional<SingleLogoutServices> single_logout_services;
    std::optional<NameIdFormats> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<AttributeConsumingServices> attribute_consuming_services;
    std::optional<DiscoveryResponses> discovery_responses;
    std::optional<SpEidas> eidas;
    std::optional<ExtensionList1> role_extensions;
    std::optional<Organization> organization;
    std::optional<Contacts> contacts;
    std::optional<Registration> registration;
    std::optional<EntityAttributes> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<ExtensionList1> entity_extensions;
};

struct IdpProjectionJson {
    rfl::Literal<"idp"> role;
    EntityId entity_id;
    bool want_authn_requests_signed = false;
    SingleSignOnServices single_sign_on_services;
    std::optional<SingleLogoutServices> single_logout_services;
    std::optional<NameIdFormats> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<AttributeDeclarations> attributes;
    std::optional<Scopes> scopes;
    std::optional<DiscoHints> disco_hints;
    std::optional<IdpEidas> eidas;
    std::optional<ExtensionList1> role_extensions;
    std::optional<Organization> organization;
    std::optional<Contacts> contacts;
    std::optional<Registration> registration;
    std::optional<EntityAttributes> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<ExtensionList1> entity_extensions;
};

// The shape `MetadataDescription`: the metadata file, then the members of the projection.
template <class Projection> struct DescriptionJson {
    MetadataUseOut metadata;
    rfl::Flatten<Projection> descriptor;
};

static SpProjectionJson projection_of(const SpDescriptor &sp) {
    SpProjectionJson projection = {
        .entity_id = sp.entity_id,
        .authn_requests_signed = sp.authn_requests_signed,
        .want_assertions_signed = sp.want_assertions_signed,
        .single_logout_services = sp.single_logout_services,
        .name_id_formats = sp.name_id_formats,
        .ui_info = sp.ui_info,
        .attribute_consuming_services = sp.attribute_consuming_services,
        .discovery_responses = sp.discovery_responses,
        .eidas = sp.eidas,
        .role_extensions = sp.role_extensions,
        .organization = sp.organization,
        .contacts = sp.contacts,
        .registration = sp.registration,
        .entity_attributes = sp.entity_attributes,
        .algorithm_support = sp.algorithm_support,
        .entity_extensions = sp.entity_extensions,
    };
    if (!sp.assertion_consumer_services.endpoints.items.empty()) {
        projection.assertion_consumer_services = sp.assertion_consumer_services;
    }
    return projection;
}

static IdpProjectionJson projection_of(const IdpDescriptor &idp) {
    return IdpProjectionJson{
        .entity_id = idp.entity_id,
        .want_authn_requests_signed = idp.want_authn_requests_signed,
        .single_sign_on_services = idp.single_sign_on_services,
        .single_logout_services = idp.single_logout_services,
        .name_id_formats = idp.name_id_formats,
        .ui_info = idp.ui_info,
        .attributes = idp.attributes,
        .scopes = idp.scopes,
        .disco_hints = idp.disco_hints,
        .eidas = idp.eidas,
        .role_extensions = idp.role_extensions,
        .organization = idp.organization,
        .contacts = idp.contacts,
        .registration = idp.registration,
        .entity_attributes = idp.entity_attributes,
        .algorithm_support = idp.algorithm_support,
        .entity_extensions = idp.entity_extensions,
    };
}

std::string encode_metadata_description(const std::string &id,
                                        const MetadataDescription &description) {
    const SamlForm &form = description.descriptor.form;
    switch (role_of(form)) {
    case SpDescriptor::role: {
        const DescriptionJson<SpProjectionJson> result = {
            .metadata = to_result(description.metadata),
            .descriptor = projection_of(std::get<SpDescriptor>(form)),
        };
        return write_result_response(id, result);
    }
    case IdpDescriptor::role: {
        const DescriptionJson<IdpProjectionJson> result = {
            .metadata = to_result(description.metadata),
            .descriptor = projection_of(std::get<IdpDescriptor>(form)),
        };
        return write_result_response(id, result);
    }
    }
}

} // namespace json
