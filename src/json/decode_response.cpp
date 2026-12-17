// The parameters of response.create (decode.hpp): the assertions that the response has.
// The functions set the default of each parameter that openrpc.json gives.
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "../limits.hpp"
#include "decode.hpp"
#include "params.hpp"

namespace json {

// The lifetime of a subject confirmation and of the conditions of an assertion.
static constexpr int64_t DEFAULT_LIFETIME_SECONDS = 300;
// The time before the present time in the NotBefore of the conditions.
static constexpr int64_t DEFAULT_NOT_BEFORE_SKEW_SECONDS = 0;
// The class of an authentication context with no class and no declaration.
static constexpr char DEFAULT_AUTHN_CONTEXT_CLASS[] =
    "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

// ---- The JSON values as they come ----

struct ConfirmationInputJson {
    std::optional<std::string> recipient;
    std::optional<int64_t> lifetime_seconds;
    std::optional<std::string> address;
};

struct SubjectInputJson {
    NameId name_id;
    std::optional<ConfirmationInputJson> confirmation;
};

struct ProxyRestrictionJson {
    std::optional<int64_t> count;
    std::optional<std::vector<std::string>> audiences;
};

struct ConditionsInputJson {
    std::optional<int64_t> lifetime_seconds;
    std::optional<int64_t> not_before_skew_seconds;
    // One list of entity IDs for each saml:AudienceRestriction.
    std::optional<std::vector<std::vector<std::string>>> audiences;
    std::optional<bool> one_time_use;
    std::optional<ProxyRestrictionJson> proxy_restriction;
};

struct SubjectLocalityJson {
    std::optional<std::string> address;
    std::optional<std::string> dns_name;
};

struct AuthnContextJson {
    std::optional<std::string> class_ref;
    std::optional<std::string> decl_ref;
    std::optional<std::vector<std::string>> authenticating_authorities;
};

struct AuthnStatementInputJson {
    std::string authn_instant;
    std::optional<std::string> session_index;
    std::optional<int64_t> session_lifetime_seconds;
    std::optional<AuthnContextJson> context;
    std::optional<SubjectLocalityJson> subject_locality;
};

struct AssertionInputJson {
    SubjectInputJson subject;
    std::optional<ConditionsInputJson> conditions;
    std::optional<std::vector<AuthnStatementInputJson>> authn_statements;
    std::optional<std::vector<Attribute>> attributes;
};

struct ResponseCreateParamsJson {
    std::string sp;
    std::optional<std::string> destination;
    std::optional<std::string> in_response_to;
    std::optional<Status> status;
    std::optional<std::vector<AssertionInputJson>> assertions;
    std::optional<std::vector<CallerElement>> extensions;
};

// ---- The read of each object ----

static ConfirmationInputJson read_confirmation(yyjson_val *value) {
    ConfirmationInputJson confirmation;
    Members members = expect_members(value, "confirmation");
    while (members.next()) {
        if (members.take("recipient")) {
            confirmation.recipient = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("lifetime_seconds")) {
            confirmation.lifetime_seconds = expect_integer(members.value, members.name, 1, 3600);
        } else if (members.take("address")) {
            confirmation.address = expect_text(members.value, members.name, 256);
        } else {
            throw unknown_parameter();
        }
    }
    return confirmation;
}

static SubjectInputJson read_subject(yyjson_val *value) {
    SubjectInputJson subject;
    Members members = expect_members(value, "subject");
    while (members.next()) {
        if (members.take("name_id")) {
            subject.name_id = read_name_id(members.value, members.name);
        } else if (members.take("confirmation")) {
            subject.confirmation = read_confirmation(members.value);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("name_id");
    return subject;
}

static ProxyRestrictionJson read_proxy_restriction(yyjson_val *value) {
    ProxyRestrictionJson restriction;
    Members members = expect_members(value, "proxy_restriction");
    while (members.next()) {
        if (members.take("count")) {
            restriction.count = expect_integer(members.value, members.name, 0, 1000);
        } else if (members.take("audiences")) {
            restriction.audiences = expect_texts(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    return restriction;
}

// The member `conditions.audiences`: one list of entity IDs for each
// saml:AudienceRestriction. to_conditions refuses a list with no entity ID.
static std::vector<std::vector<std::string>> read_audiences(yyjson_val *value) {
    std::vector<std::vector<std::string>> audiences;
    for (yyjson_val *list : expect_items(value, "audiences")) {
        std::vector<std::string> restriction;
        for (yyjson_val *item : expect_items(list, "audiences")) {
            restriction.push_back(expect_text(item, "audiences", MAX_ENTITY_ID_BYTES));
        }
        audiences.push_back(std::move(restriction));
    }
    return audiences;
}

static ConditionsInputJson read_conditions(yyjson_val *value) {
    ConditionsInputJson conditions;
    Members members = expect_members(value, "conditions");
    while (members.next()) {
        if (members.take("lifetime_seconds")) {
            conditions.lifetime_seconds = expect_integer(members.value, members.name, 1, 86400);
        } else if (members.take("not_before_skew_seconds")) {
            conditions.not_before_skew_seconds =
                expect_integer(members.value, members.name, 0, 600);
        } else if (members.take("audiences")) {
            conditions.audiences = read_audiences(members.value);
        } else if (members.take("one_time_use")) {
            conditions.one_time_use = expect_bool(members.value, members.name);
        } else if (members.take("proxy_restriction")) {
            conditions.proxy_restriction = read_proxy_restriction(members.value);
        } else {
            throw unknown_parameter();
        }
    }
    return conditions;
}

static SubjectLocalityJson read_subject_locality(yyjson_val *value) {
    SubjectLocalityJson locality;
    Members members = expect_members(value, "subject_locality");
    while (members.next()) {
        if (members.take("address")) {
            locality.address = expect_text(members.value, members.name, 256);
        } else if (members.take("dns_name")) {
            locality.dns_name = expect_text(members.value, members.name, 256);
        } else {
            throw unknown_parameter();
        }
    }
    return locality;
}

static AuthnContextJson read_authn_context(yyjson_val *value) {
    AuthnContextJson context;
    Members members = expect_members(value, "context");
    while (members.next()) {
        if (members.take("class_ref")) {
            context.class_ref = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("decl_ref")) {
            context.decl_ref = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("authenticating_authorities")) {
            context.authenticating_authorities =
                expect_texts(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    return context;
}

static AuthnStatementInputJson read_authn_statement(yyjson_val *value) {
    AuthnStatementInputJson statement;
    Members members = expect_members(value, "authn_statements");
    while (members.next()) {
        if (members.take("authn_instant")) {
            statement.authn_instant = expect_text(members.value, members.name, 64);
        } else if (members.take("session_index")) {
            statement.session_index = expect_text(members.value, members.name, 256);
        } else if (members.take("session_lifetime_seconds")) {
            statement.session_lifetime_seconds =
                expect_integer(members.value, members.name, 1, 31536000);
        } else if (members.take("context")) {
            statement.context = read_authn_context(members.value);
        } else if (members.take("subject_locality")) {
            statement.subject_locality = read_subject_locality(members.value);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("authn_instant");
    return statement;
}

static AssertionInputJson read_assertion(yyjson_val *value) {
    AssertionInputJson assertion;
    Members members = expect_members(value, "assertions");
    while (members.next()) {
        if (members.take("subject")) {
            assertion.subject = read_subject(members.value);
        } else if (members.take("conditions")) {
            assertion.conditions = read_conditions(members.value);
        } else if (members.take("authn_statements")) {
            std::vector<AuthnStatementInputJson> statements;
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                statements.push_back(read_authn_statement(item));
            }
            assertion.authn_statements = statements;
        } else if (members.take("attributes")) {
            std::vector<Attribute> attributes;
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                attributes.push_back(read_attribute(item));
            }
            assertion.attributes = attributes;
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("subject");
    return assertion;
}

// ---- The conversions and the checks that need more than one value ----

// The context of an authentication statement. With no class and no declaration the class
// is "unspecified".
static AuthnContext to_params(const AuthnContextJson &value) {
    AuthnContext context = {
        .class_ref = value.class_ref,
        .decl_ref = value.decl_ref,
        .authenticating_authorities =
            value.authenticating_authorities.value_or(std::vector<std::string>{}),
    };
    if (context.class_ref.has_value() && context.decl_ref.has_value()) {
        throw invalid_params(ErrorDetail::AUTHN_CONTEXT,
                             "an authentication context must have a class_ref or a decl_ref, "
                             "and not the two");
    }
    if (!context.class_ref.has_value() && !context.decl_ref.has_value()) {
        context.class_ref = DEFAULT_AUTHN_CONTEXT_CLASS;
    }
    return context;
}

static ConditionsInput to_params(const ConditionsInputJson &value, const std::string &sp) {
    ConditionsInput conditions = {
        .lifetime_seconds = value.lifetime_seconds.value_or(DEFAULT_LIFETIME_SECONDS),
        .not_before_skew_seconds =
            value.not_before_skew_seconds.value_or(DEFAULT_NOT_BEFORE_SKEW_SECONDS),
        .audiences = {},
        .one_time_use = value.one_time_use.value_or(false),
    };
    for (const std::vector<std::string> &restriction :
         value.audiences.value_or(std::vector<std::vector<std::string>>{})) {
        if (restriction.empty()) {
            throw invalid_params(ErrorDetail::WRONG_TYPE,
                                 "an item of audiences must be a list of entity IDs");
        }
        conditions.audiences.push_back(restriction);
    }
    // `sp` is the default audience.
    if (conditions.audiences.empty()) {
        conditions.audiences = {{sp}};
    }
    if (value.proxy_restriction.has_value()) {
        const ProxyRestrictionJson &restriction = value.proxy_restriction.value();
        conditions.proxy_restriction = ProxyRestriction{
            .count = restriction.count,
            .audiences = restriction.audiences.value_or(std::vector<std::string>{}),
        };
    }
    return conditions;
}

static AuthnStatementInput to_params(const AuthnStatementInputJson &value) {
    AuthnStatementInput statement = {
        .authn_instant = value.authn_instant,
        .session_index = value.session_index.value_or(""),
        .session_lifetime_seconds = value.session_lifetime_seconds,
        .context = to_params(value.context.value_or(AuthnContextJson{})),
    };
    if (value.subject_locality.has_value()) {
        const SubjectLocalityJson &locality = value.subject_locality.value();
        statement.subject_locality = SubjectLocality{
            .address = locality.address,
            .dns_name = locality.dns_name,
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
                .name_id = value.subject.name_id,
                .confirmation =
                    {
                        .recipient = confirmation.recipient.value_or(""),
                        .lifetime_seconds =
                            confirmation.lifetime_seconds.value_or(DEFAULT_LIFETIME_SECONDS),
                        .address = confirmation.address,
                    },
            },
        .conditions = to_params(value.conditions.value_or(ConditionsInputJson{}), sp),
    };
    for (const AuthnStatementInputJson &statement :
         value.authn_statements.value_or(std::vector<AuthnStatementInputJson>{})) {
        assertion.authn_statements.push_back(to_params(statement));
    }
    for (const Attribute &attribute : value.attributes.value_or(std::vector<Attribute>{})) {
        assertion.attributes.push_back(attribute);
    }
    return assertion;
}

ResponseCreateParams decode_response_create_params(const std::string &line) {
    Params params = read_params(line);
    ResponseCreateParamsJson values;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("sp")) {
            values.sp = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else if (members.take("destination")) {
            values.destination = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("in_response_to")) {
            values.in_response_to = expect_text(members.value, members.name, MAX_SIGNED_ID_BYTES);
        } else if (members.take("status")) {
            values.status = read_status(members.value);
        } else if (members.take("assertions")) {
            std::vector<AssertionInputJson> assertions;
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                assertions.push_back(read_assertion(item));
            }
            values.assertions = assertions;
        } else if (members.take("extensions")) {
            values.extensions = read_elements(members.value, members.name);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("sp");
    ResponseCreateParams result = {
        .sp = values.sp,
        .destination = values.destination.value_or(""),
        .in_response_to = values.in_response_to.value_or(""),
        .status = values.status.value_or(Status{.code = STATUS_SUCCESS}),
        .extensions = values.extensions.value_or(std::vector<CallerElement>{}),
    };
    for (const AssertionInputJson &assertion :
         values.assertions.value_or(std::vector<AssertionInputJson>{})) {
        result.assertions.push_back(to_params(assertion, result.sp));
    }
    return result;
}

} // namespace json
