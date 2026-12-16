// The parameters of response.create (decode.hpp): the assertions that the response has.
// The conversions set the default of each parameter that openrpc.json gives.
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "decode.hpp"
#include "params_reflect.hpp"

namespace json {

// The lifetime of a subject confirmation and of the conditions of an assertion.
static constexpr int64_t DEFAULT_LIFETIME_SECONDS = 300;
// The time before the present time in the NotBefore of the conditions.
static constexpr int64_t DEFAULT_NOT_BEFORE_SKEW_SECONDS = 0;
// The class of an authentication context with no class and no declaration.
static constexpr char DEFAULT_AUTHN_CONTEXT_CLASS[] =
    "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

struct ConfirmationInputJson {
    std::optional<Text> recipient;
    std::optional<ParamInteger<1, 3600>> lifetime_seconds;
    std::optional<ParamText<1, 256>> address;
};

struct SubjectInputJson {
    NameIdJson name_id;
    std::optional<ConfirmationInputJson> confirmation;
};

struct ProxyRestrictionJson {
    std::optional<ParamInteger<0, 1000>> count;
    std::optional<std::vector<EntityText>> audiences;
};

struct ConditionsInputJson {
    std::optional<ParamInteger<1, 86400>> lifetime_seconds;
    std::optional<ParamInteger<0, 600>> not_before_skew_seconds;
    // One list of entity IDs for each saml:AudienceRestriction.
    std::optional<std::vector<std::vector<EntityText>>> audiences;
    std::optional<bool> one_time_use;
    std::optional<ProxyRestrictionJson> proxy_restriction;
};

struct SubjectLocalityJson {
    std::optional<ParamText<1, 256>> address;
    std::optional<ParamText<1, 256>> dns_name;
};

struct AuthnContextJson {
    std::optional<Text> class_ref;
    std::optional<Text> decl_ref;
    std::optional<std::vector<EntityText>> authenticating_authorities;
};

struct AuthnStatementInputJson {
    ParamText<1, 64> authn_instant;
    std::optional<ParamText<1, 256>> session_index;
    std::optional<ParamInteger<1, 31536000>> session_lifetime_seconds;
    std::optional<AuthnContextJson> context;
    std::optional<SubjectLocalityJson> subject_locality;
};

struct AssertionInputJson {
    SubjectInputJson subject;
    std::optional<ConditionsInputJson> conditions;
    std::optional<std::vector<AuthnStatementInputJson>> authn_statements;
    std::optional<std::vector<AttributeJson>> attributes;
};

struct ResponseCreateParamsJson {
    EntityText sp;
    std::optional<Text> destination;
    std::optional<MessageIdText> in_response_to;
    std::optional<StatusJson> status;
    std::optional<std::vector<AssertionInputJson>> assertions;
    std::optional<std::vector<CallerElement>> extensions;
};

// The context of an authentication statement. With no class and no declaration the class
// is "unspecified".
static AuthnContext to_params(const AuthnContextJson &value) {
    AuthnContext context = {
        .class_ref = text_of(value.class_ref),
        .decl_ref = text_of(value.decl_ref),
        .authenticating_authorities = texts_of(value.authenticating_authorities),
    };
    if (context.class_ref.has_value() && context.decl_ref.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::AUTHN_CONTEXT,
            .message = "an authentication context must have a class_ref or a decl_ref, "
                       "and not the two",
        };
    }
    if (!context.class_ref.has_value() && !context.decl_ref.has_value()) {
        context.class_ref = DEFAULT_AUTHN_CONTEXT_CLASS;
    }
    return context;
}

static ConditionsInput to_params(const ConditionsInputJson &value, const std::string &sp) {
    ConditionsInput conditions = {
        .lifetime_seconds = number_of(value.lifetime_seconds).value_or(DEFAULT_LIFETIME_SECONDS),
        .not_before_skew_seconds =
            number_of(value.not_before_skew_seconds).value_or(DEFAULT_NOT_BEFORE_SKEW_SECONDS),
        .audiences = {},
        .one_time_use = value.one_time_use.value_or(false),
    };
    for (const std::vector<EntityText> &restriction :
         value.audiences.value_or(std::vector<std::vector<EntityText>>{})) {
        if (restriction.empty()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::WRONG_TYPE,
                .message = "an item of audiences must be a list of entity IDs",
            };
        }
        std::vector<std::string> audiences;
        for (const EntityText &audience : restriction) {
            audiences.push_back(audience.text);
        }
        conditions.audiences.push_back(std::move(audiences));
    }
    // `sp` is the default audience.
    if (conditions.audiences.empty()) {
        conditions.audiences = {{sp}};
    }
    if (value.proxy_restriction.has_value()) {
        conditions.proxy_restriction = ProxyRestriction{
            .count = number_of(value.proxy_restriction.value().count),
            .audiences = texts_of(value.proxy_restriction.value().audiences),
        };
    }
    return conditions;
}

static AuthnStatementInput to_params(const AuthnStatementInputJson &value) {
    AuthnStatementInput statement = {
        .authn_instant = value.authn_instant.text,
        .session_index = text_of(value.session_index).value_or(""),
        .session_lifetime_seconds = number_of(value.session_lifetime_seconds),
        .context = to_params(value.context.value_or(AuthnContextJson{})),
    };
    if (value.subject_locality.has_value()) {
        statement.subject_locality = SubjectLocality{
            .address = text_of(value.subject_locality.value().address),
            .dns_name = text_of(value.subject_locality.value().dns_name),
        };
    }
    return statement;
}

static AssertionInput to_params(const AssertionInputJson &value, const std::string &sp) {
    ConfirmationInputJson confirmation =
        value.subject.confirmation.value_or(ConfirmationInputJson{});
    AssertionInput assertion = {
        .subject =
            {
                .name_id = to_params(value.subject.name_id),
                .confirmation =
                    {
                        .recipient = text_of(confirmation.recipient).value_or(""),
                        .lifetime_seconds = number_of(confirmation.lifetime_seconds)
                                                .value_or(DEFAULT_LIFETIME_SECONDS),
                        .address = text_of(confirmation.address),
                    },
            },
        .conditions = to_params(value.conditions.value_or(ConditionsInputJson{}), sp),
    };
    for (const AuthnStatementInputJson &statement :
         value.authn_statements.value_or(std::vector<AuthnStatementInputJson>{})) {
        assertion.authn_statements.push_back(to_params(statement));
    }
    for (const AttributeJson &attribute : value.attributes.value_or(std::vector<AttributeJson>{})) {
        assertion.attributes.push_back(to_params(attribute));
    }
    return assertion;
}

ResponseCreateParams decode_response_create_params(const std::string &line) {
    ResponseCreateParamsJson params = read_params<ResponseCreateParamsJson>(line);
    ResponseCreateParams result = {
        .sp = params.sp.text,
        .destination = text_of(params.destination).value_or(""),
        .in_response_to = text_of(params.in_response_to).value_or(""),
        .status = status_of(params.status),
        .extensions = params.extensions.value_or(std::vector<CallerElement>{}),
    };
    for (const AssertionInputJson &assertion :
         params.assertions.value_or(std::vector<AssertionInputJson>{})) {
        result.assertions.push_back(to_params(assertion, result.sp));
    }
    return result;
}

} // namespace json
