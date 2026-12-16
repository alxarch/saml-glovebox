// entities/<sha1>.json of a manifest (entity_file.hpp). The file has the structs of
// descriptor_model.hpp, so this function is in a file of its own: the other files of
// `saml-glovebox publish` do not compile again when a struct of the descriptor changes.
//
// The members of the descriptor have the names and the forms of the descriptor, and the
// parts of descriptor_reflect.hpp write them. A list with no item is not in the file
// (ListPart), and "idp" or "sp" is not in it for the role that EntityRoles does not have.
// The file has no extension element with no type: entity_facts reads none.
#include "entity_file.hpp"

#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "../entity_facts.hpp"
#include "../refusal.hpp"
#include "descriptor_reflect.hpp"

namespace json {

struct OtherEndpointJson {
    std::string kind;
    std::string binding_uri;
    std::string location;
};

struct IdpRoleJson {
    SingleSignOnServices single_sign_on_services;
    std::optional<SingleLogoutServices> single_logout_services;
    std::optional<NameIdFormats> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<AttributeDeclarations> attributes;
    std::optional<Scopes> scopes;
    std::optional<DiscoHints> disco_hints;
    std::optional<IdpEidas> eidas;
    std::optional<std::vector<OtherEndpointJson>> other_endpoints;
};

struct SpRoleJson {
    std::optional<AssertionConsumerServices> assertion_consumer_services;
    std::optional<SingleLogoutServices> single_logout_services;
    std::optional<NameIdFormats> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<AttributeConsumingServices> attribute_consuming_services;
    std::optional<DiscoveryResponses> discovery_responses;
    std::optional<SpEidas> eidas;
    std::optional<std::vector<OtherEndpointJson>> other_endpoints;
};

struct EntityFileJson {
    int64_t version = ENTITY_FILE_VERSION;
    // The protocol of the entity: EntityFacts is a SAML entity.
    rfl::Literal<"saml"> protocol;
    EntityId entity_id;
    std::optional<Organization> organization;
    std::optional<Contacts> contacts;
    std::optional<Registration> registration;
    std::optional<EntityAttributes> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<IdpRoleJson> idp;
    std::optional<SpRoleJson> sp;
};

static std::optional<std::vector<OtherEndpointJson>>
other_endpoints_of(const std::vector<OtherEndpoint> &endpoints) {
    if (endpoints.empty()) {
        return std::nullopt;
    }
    std::vector<OtherEndpointJson> result;
    for (const OtherEndpoint &endpoint : endpoints) {
        result.push_back({
            .kind = std::string(endpoint_kind_text(endpoint.kind)),
            .binding_uri = endpoint.binding_uri,
            .location = endpoint.location,
        });
    }
    return result;
}

static IdpRoleJson idp_role_of(const PublishedRole &role) {
    const IdpDescriptor &idp = std::get<IdpDescriptor>(role.descriptor.form);
    return IdpRoleJson{
        .single_sign_on_services = idp.single_sign_on_services,
        .single_logout_services = idp.single_logout_services,
        .name_id_formats = idp.name_id_formats,
        .ui_info = idp.ui_info,
        .attributes = idp.attributes,
        .scopes = idp.scopes,
        .disco_hints = idp.disco_hints,
        .eidas = idp.eidas,
        .other_endpoints = other_endpoints_of(role.other_endpoints),
    };
}

static SpRoleJson sp_role_of(const PublishedRole &role) {
    const SpDescriptor &sp = std::get<SpDescriptor>(role.descriptor.form);
    SpRoleJson result = {
        .single_logout_services = sp.single_logout_services,
        .name_id_formats = sp.name_id_formats,
        .ui_info = sp.ui_info,
        .attribute_consuming_services = sp.attribute_consuming_services,
        .discovery_responses = sp.discovery_responses,
        .eidas = sp.eidas,
        .other_endpoints = other_endpoints_of(role.other_endpoints),
    };
    if (!sp.assertion_consumer_services.endpoints.items.empty()) {
        result.assertion_consumer_services = sp.assertion_consumer_services;
    }
    return result;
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
    EntityFileJson file = {
        .entity_id = {.text = entity_id_of(form)},
        .organization = organization_of(form),
        .contacts = contacts_of(form),
        .registration = registration_of(form),
        .entity_attributes = entity_attributes_of(form),
        .algorithm_support = algorithm_support_of(form),
    };
    if (idp != nullptr) {
        file.idp = idp_role_of(*idp);
    }
    if (sp != nullptr) {
        file.sp = sp_role_of(*sp);
    }
    std::optional<std::string> text = write_json(file);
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
