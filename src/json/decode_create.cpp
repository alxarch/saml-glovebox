// The parameters of authn_request.create and of the two logout create methods
// (decode.hpp). The functions set the default of each parameter that openrpc.json gives.
#include <optional>
#include <string>
#include <vector>

#include "../limits.hpp"
#include "../words.hpp"
#include "decode.hpp"
#include "params.hpp"

namespace json {

// The member `binding` of a create method.
static Binding read_binding(yyjson_val *value) {
    std::optional<Binding> binding = binding_from_text(expect_word(value, "binding"));
    if (!binding.has_value()) {
        throw invalid_params(ErrorDetail::BINDING, "the binding must be redirect or post");
    }
    return binding.value();
}

// ---- authn_request.create ----

static NameIdPolicy read_name_id_policy(yyjson_val *value) {
    NameIdPolicy policy;
    Members members = expect_members(value, "name_id_policy");
    while (members.next()) {
        if (members.take("format")) {
            policy.format = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("sp_name_qualifier")) {
            policy.sp_name_qualifier =
                expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("allow_create")) {
            policy.allow_create = expect_bool(members.value, members.name);
        } else {
            throw unknown_parameter();
        }
    }
    return policy;
}

// No comparison in the request: the message gets no Comparison attribute.
static RequestedAuthnContext read_requested_authn_context(yyjson_val *value) {
    RequestedAuthnContext context;
    Members members = expect_members(value, "requested_authn_context");
    while (members.next()) {
        if (members.take("comparison")) {
            // SAML also has `maximum` and `better`. The process has no check of a response
            // for them (require.authn_context of response.verify), so it does not ask an
            // identity provider for them.
            context.comparison = comparison_from_text(expect_word(members.value, members.name));
            if (context.comparison != Comparison::EXACT &&
                context.comparison != Comparison::MINIMUM) {
                throw invalid_params(ErrorDetail::COMPARISON,
                                     "the comparison must be exact or minimum");
            }
        } else if (members.take("class_refs")) {
            context.class_refs = expect_texts(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("decl_refs")) {
            context.decl_refs = expect_texts(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    return context;
}

// An item of `scoping.idp_list`.
static IdpEntry read_idp_entry(yyjson_val *value) {
    IdpEntry entry;
    Members members = expect_members(value, "idp_list");
    while (members.next()) {
        if (members.take("provider_id")) {
            entry.provider_id = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else if (members.take("name")) {
            entry.name = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("loc")) {
            entry.loc = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("provider_id");
    return entry;
}

static Scoping read_scoping(yyjson_val *value) {
    Scoping scoping;
    Members members = expect_members(value, "scoping");
    while (members.next()) {
        if (members.take("proxy_count")) {
            scoping.proxy_count = expect_integer(members.value, members.name, 0, MAX_PROXY_COUNT);
        } else if (members.take("idp_list")) {
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                scoping.idp_list.push_back(read_idp_entry(item));
            }
        } else if (members.take("requester_ids")) {
            scoping.requester_ids = expect_texts(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    return scoping;
}

// The member `eidas` as the request has it. to_eidas_request makes the checks that need
// more than one value, after the read of all the parameters.
struct EidasRequestedAttributeRead {
    std::string name;
    std::optional<bool> is_required;
};

struct EidasRequestRead {
    std::optional<SpType> sp_type;
    std::optional<std::vector<EidasRequestedAttributeRead>> requested_attributes;
};

// An item of `eidas.requested_attributes`. An item that is not an object has the detail
// of the list.
static EidasRequestedAttributeRead read_eidas_requested_attribute(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw invalid_params(ErrorDetail::REQUESTED_ATTRIBUTES,
                             "each requested attribute must be an object");
    }
    EidasRequestedAttributeRead attribute;
    Members members = expect_members(value, "requested_attributes");
    while (members.next()) {
        if (members.take("name")) {
            attribute.name = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("is_required")) {
            attribute.is_required = expect_bool(members.value, members.name);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("name");
    return attribute;
}

static EidasRequestRead read_eidas(yyjson_val *value) {
    EidasRequestRead eidas;
    Members members = expect_members(value, "eidas");
    while (members.next()) {
        if (members.take("sp_type")) {
            eidas.sp_type = sp_type_from_text(expect_word(members.value, members.name));
            if (!eidas.sp_type.has_value()) {
                throw invalid_params(ErrorDetail::SP_TYPE, "sp_type must be public or private");
            }
        } else if (members.take("requested_attributes")) {
            std::vector<EidasRequestedAttributeRead> attributes;
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                attributes.push_back(read_eidas_requested_attribute(item));
            }
            eidas.requested_attributes = attributes;
        } else {
            throw unknown_parameter();
        }
    }
    return eidas;
}

static EidasRequest to_eidas_request(const EidasRequestRead &value) {
    EidasRequest request = {.sp_type = value.sp_type};
    if (!value.requested_attributes.has_value()) {
        throw invalid_params(ErrorDetail::REQUESTED_ATTRIBUTES,
                             "requested_attributes is necessary");
    }
    for (const EidasRequestedAttributeRead &item : value.requested_attributes.value()) {
        if (!item.is_required.has_value()) {
            throw invalid_params(ErrorDetail::IS_REQUIRED, "is_required is necessary");
        }
        EidasRequestedAttribute attribute = {
            .name = item.name,
            .is_required = item.is_required.value(),
        };
        for (const EidasRequestedAttribute &other : request.requested_attributes) {
            if (other.name == attribute.name) {
                throw invalid_params(ErrorDetail::REQUESTED_ATTRIBUTES,
                                     "a requested attribute is named two times");
            }
        }
        request.requested_attributes.push_back(attribute);
    }
    if (request.requested_attributes.empty()) {
        throw invalid_params(ErrorDetail::REQUESTED_ATTRIBUTES,
                             "at least one requested attribute is necessary");
    }
    return request;
}

// The member `options`. `eidas` gets the member `eidas` as the request has it.
static AuthnRequestDetails read_authn_request_options(yyjson_val *value,
                                                      std::optional<EidasRequestRead> &eidas) {
    AuthnRequestDetails details;
    Members members = expect_members(value, "options");
    while (members.next()) {
        if (members.take("force_authn")) {
            details.force_authn = expect_bool(members.value, members.name);
        } else if (members.take("is_passive")) {
            details.is_passive = expect_bool(members.value, members.name);
        } else if (members.take("provider_name")) {
            details.provider_name = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("name_id_policy")) {
            details.name_id_policy = read_name_id_policy(members.value);
        } else if (members.take("requested_authn_context")) {
            details.requested_authn_context = read_requested_authn_context(members.value);
        } else if (members.take("scoping")) {
            details.scoping = read_scoping(members.value);
        } else if (members.take("subject_name_id")) {
            details.subject_name_id = read_name_id(members.value, members.name);
        } else if (members.take("attribute_consuming_service_index")) {
            details.attribute_consuming_service_index =
                expect_integer(members.value, members.name, 0, 65535);
        } else if (members.take("assertion_consumer_service_index")) {
            details.assertion_consumer_service_index =
                expect_integer(members.value, members.name, 0, 65535);
        } else if (members.take("extensions")) {
            details.extensions = read_elements(members.value, members.name);
        } else if (members.take("eidas")) {
            eidas = read_eidas(members.value);
        } else {
            throw unknown_parameter();
        }
    }
    return details;
}

AuthnRequestCreateParams decode_authn_request_create_params(const std::string &line) {
    Params params = read_params(line);
    AuthnRequestCreateParams result;
    std::optional<EidasRequestRead> eidas;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("idp")) {
            result.idp = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else if (members.take("binding")) {
            result.binding = read_binding(members.value);
        } else if (members.take("relay_state")) {
            result.relay_state = expect_text(members.value, members.name, MAX_RELAY_STATE_BYTES);
        } else if (members.take("options")) {
            result.options = read_authn_request_options(members.value, eidas);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("idp");
    if (eidas.has_value()) {
        result.options.eidas = to_eidas_request(eidas.value());
    }
    return result;
}

// ---- The logout create methods ----

LogoutRequestCreateParams decode_logout_request_create_params(const std::string &line) {
    Params params = read_params(line);
    LogoutRequestCreateParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("peer")) {
            result.peer = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else if (members.take("name_id")) {
            result.name_id = read_name_id(members.value, members.name);
        } else if (members.take("session_indexes")) {
            result.session_indexes = expect_texts(members.value, members.name, 256);
        } else if (members.take("reason")) {
            result.reason = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("binding")) {
            result.binding = read_binding(members.value);
        } else if (members.take("relay_state")) {
            result.relay_state = expect_text(members.value, members.name, MAX_RELAY_STATE_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("peer");
    members.expect("name_id");
    return result;
}

LogoutResponseCreateParams decode_logout_response_create_params(const std::string &line) {
    Params params = read_params(line);
    // The status "success" if the request has no status.
    LogoutResponseCreateParams result = {.status = {.code = STATUS_SUCCESS}};
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("peer")) {
            result.peer = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else if (members.take("in_response_to")) {
            result.in_response_to = expect_text(members.value, members.name, MAX_SIGNED_ID_BYTES);
        } else if (members.take("status")) {
            result.status = read_status(members.value);
        } else if (members.take("binding")) {
            result.binding = read_binding(members.value);
        } else if (members.take("relay_state")) {
            result.relay_state = expect_text(members.value, members.name, MAX_RELAY_STATE_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("peer");
    members.expect("in_response_to");
    return result;
}

} // namespace json
