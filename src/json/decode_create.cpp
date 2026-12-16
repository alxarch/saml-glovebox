// The parameters of authn_request.create and of the two logout create methods
// (decode.hpp). The conversions set the default of each parameter that openrpc.json gives.
#include <optional>
#include <string>
#include <vector>

#include "decode.hpp"
#include "params_reflect.hpp"

namespace json {

// ---- authn_request.create ----

struct NameIdPolicyJson {
    std::optional<Text> format;
    std::optional<Text> sp_name_qualifier;
    std::optional<bool> allow_create;
};

struct RequestedAuthnContextJson {
    std::optional<
        ParamWord<Comparison, comparison_from_text, "comparison", "the comparison is not known">>
        comparison;
    std::optional<std::vector<Text>> class_refs;
    std::optional<std::vector<Text>> decl_refs;
};

struct IdpEntryJson {
    EntityText provider_id;
    std::optional<Text> name;
    std::optional<Text> loc;
};

struct ScopingJson {
    std::optional<ParamInteger<0, 1000>> proxy_count;
    std::optional<std::vector<IdpEntryJson>> idp_list;
    std::optional<std::vector<EntityText>> requester_ids;
};

struct EidasRequestedAttributeJson {
    Text name;
    std::optional<bool> is_required;
};

struct EidasRequestJson {
    std::optional<
        ParamWord<SpType, sp_type_from_text, "sp_type", "sp_type must be public or private">>
        sp_type;
    std::optional<std::vector<EidasRequestedAttributeJson>> requested_attributes;
};

struct AuthnRequestOptionsJson {
    std::optional<bool> force_authn;
    std::optional<bool> is_passive;
    std::optional<Text> provider_name;
    std::optional<NameIdPolicyJson> name_id_policy;
    std::optional<RequestedAuthnContextJson> requested_authn_context;
    std::optional<ScopingJson> scoping;
    std::optional<NameIdJson> subject_name_id;
    std::optional<ParamInteger<0, 65535>> attribute_consuming_service_index;
    std::optional<ParamInteger<0, 65535>> assertion_consumer_service_index;
    std::optional<std::vector<CallerElement>> extensions;
    std::optional<EidasRequestJson> eidas;
};

struct AuthnRequestCreateParamsJson {
    EntityText idp;
    std::optional<BindingWord> binding;
    std::optional<RelayStateText> relay_state;
    std::optional<AuthnRequestOptionsJson> options;
};

} // namespace json

namespace rfl::parsing {

// An item of `requested_attributes` that is not an object has the detail of the list.
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::EidasRequestedAttributeJson,
              ::json::ReflectProcessors> {
    static Result<::json::EidasRequestedAttributeJson> read(const ::json::ReflectReader &reader,
                                                            const ::json::ReflectInput &var) {
        if (!reader.to_object(var)) {
            return error("requested_attributes: each requested attribute must be an object");
        }
        return ::json::StructPart<::json::EidasRequestedAttributeJson>::read(reader, var);
    }
};

} // namespace rfl::parsing

namespace json {

static std::optional<Binding> binding_of(const std::optional<BindingWord> &word) {
    if (!word.has_value()) {
        return std::nullopt;
    }
    return word.value().value;
}

static EidasRequest to_params(const EidasRequestJson &value) {
    EidasRequest request;
    if (value.sp_type.has_value()) {
        request.sp_type = value.sp_type.value().value;
    }
    if (!value.requested_attributes.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::REQUESTED_ATTRIBUTES,
            .message = "requested_attributes is necessary",
        };
    }
    for (const EidasRequestedAttributeJson &item : value.requested_attributes.value()) {
        if (!item.is_required.has_value()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::IS_REQUIRED,
                .message = "is_required is necessary",
            };
        }
        EidasRequestedAttribute attribute = {
            .name = item.name.text,
            .is_required = item.is_required.value(),
        };
        for (const EidasRequestedAttribute &other : request.requested_attributes) {
            if (other.name == attribute.name) {
                throw Refusal{
                    .reason = ErrorReason::INVALID_PARAMS,
                    .detail = ErrorDetail::REQUESTED_ATTRIBUTES,
                    .message = "a requested attribute is named two times",
                };
            }
        }
        request.requested_attributes.push_back(attribute);
    }
    if (request.requested_attributes.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::REQUESTED_ATTRIBUTES,
            .message = "at least one requested attribute is necessary",
        };
    }
    return request;
}

static AuthnRequestDetails to_params(const AuthnRequestOptionsJson &options) {
    AuthnRequestDetails details = {
        .force_authn = options.force_authn,
        .is_passive = options.is_passive,
        .provider_name = text_of(options.provider_name),
        .assertion_consumer_service_index = number_of(options.assertion_consumer_service_index),
        .attribute_consuming_service_index = number_of(options.attribute_consuming_service_index),
        .extensions = options.extensions.value_or(std::vector<CallerElement>{}),
    };
    if (options.subject_name_id.has_value()) {
        details.subject_name_id = to_params(options.subject_name_id.value());
    }
    if (options.name_id_policy.has_value()) {
        const NameIdPolicyJson &policy = options.name_id_policy.value();
        details.name_id_policy = NameIdPolicy{
            .format = text_of(policy.format),
            .sp_name_qualifier = text_of(policy.sp_name_qualifier),
            .allow_create = policy.allow_create,
        };
    }
    if (options.requested_authn_context.has_value()) {
        const RequestedAuthnContextJson &context = options.requested_authn_context.value();
        // No comparison in the request: the message gets no Comparison attribute.
        RequestedAuthnContext requested = {
            .class_refs = texts_of(context.class_refs),
            .decl_refs = texts_of(context.decl_refs),
        };
        if (context.comparison.has_value()) {
            requested.comparison = context.comparison.value().value;
        }
        details.requested_authn_context = requested;
    }
    if (options.scoping.has_value()) {
        const ScopingJson &value = options.scoping.value();
        Scoping scoping = {
            .proxy_count = number_of(value.proxy_count),
            .requester_ids = texts_of(value.requester_ids),
        };
        for (const IdpEntryJson &entry : value.idp_list.value_or(std::vector<IdpEntryJson>{})) {
            scoping.idp_list.push_back(IdpEntry{
                .provider_id = entry.provider_id.text,
                .name = text_of(entry.name),
                .loc = text_of(entry.loc),
            });
        }
        details.scoping = scoping;
    }
    if (options.eidas.has_value()) {
        details.eidas = to_params(options.eidas.value());
    }
    return details;
}

AuthnRequestCreateParams decode_authn_request_create_params(const std::string &line) {
    AuthnRequestCreateParamsJson params = read_params<AuthnRequestCreateParamsJson>(line);
    return AuthnRequestCreateParams{
        .idp = params.idp.text,
        .binding = binding_of(params.binding),
        .relay_state = text_of(params.relay_state).value_or(""),
        .options = to_params(params.options.value_or(AuthnRequestOptionsJson{})),
    };
}

// ---- The logout create methods ----

struct LogoutRequestCreateParamsJson {
    EntityText peer;
    NameIdJson name_id;
    std::optional<std::vector<ParamText<1, 256>>> session_indexes;
    std::optional<Text> reason;
    std::optional<BindingWord> binding;
    std::optional<RelayStateText> relay_state;
};

struct LogoutResponseCreateParamsJson {
    EntityText peer;
    MessageIdText in_response_to;
    std::optional<StatusJson> status;
    std::optional<BindingWord> binding;
    std::optional<RelayStateText> relay_state;
};

LogoutRequestCreateParams decode_logout_request_create_params(const std::string &line) {
    LogoutRequestCreateParamsJson params = read_params<LogoutRequestCreateParamsJson>(line);
    return LogoutRequestCreateParams{
        .peer = params.peer.text,
        .name_id = to_params(params.name_id),
        .session_indexes = texts_of(params.session_indexes),
        .reason = text_of(params.reason),
        .binding = binding_of(params.binding),
        .relay_state = text_of(params.relay_state).value_or(""),
    };
}

LogoutResponseCreateParams decode_logout_response_create_params(const std::string &line) {
    LogoutResponseCreateParamsJson params = read_params<LogoutResponseCreateParamsJson>(line);
    return LogoutResponseCreateParams{
        .peer = params.peer.text,
        .in_response_to = params.in_response_to.text,
        .status = status_of(params.status),
        .binding = binding_of(params.binding),
        .relay_state = text_of(params.relay_state).value_or(""),
    };
}

} // namespace json
