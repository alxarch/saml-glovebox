// The parameters of response.create (decode.hpp): the assertions that the response has.
// The functions set the default of each parameter that openrpc.json gives.
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "../limits.hpp"
#include "../words.hpp"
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

static ConfirmationInput read_confirmation(yyjson_val *value) {
    ConfirmationInput confirmation = {.lifetime_seconds = DEFAULT_LIFETIME_SECONDS};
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

static SubjectInput read_subject(yyjson_val *value) {
    SubjectInput subject = {.confirmation = {.lifetime_seconds = DEFAULT_LIFETIME_SECONDS}};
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

static ProxyRestriction read_proxy_restriction(yyjson_val *value) {
    ProxyRestriction restriction;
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
// saml:AudienceRestriction. check_audiences refuses a list with no entity ID.
static std::vector<std::vector<std::string>> read_audiences(yyjson_val *value) {
    std::vector<std::vector<std::string>> audiences;
    for (yyjson_val *list : expect_items(value, "audiences")) {
        std::vector<std::string> restriction;
        for (yyjson_val *item : expect_items(list, "audiences")) {
            restriction.push_back(expect_any_text(item, "audiences"));
        }
        audiences.push_back(restriction);
    }
    return audiences;
}

static ConditionsInput read_conditions(yyjson_val *value) {
    ConditionsInput conditions = {
        .lifetime_seconds = DEFAULT_LIFETIME_SECONDS,
        .not_before_skew_seconds = DEFAULT_NOT_BEFORE_SKEW_SECONDS,
    };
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

static SubjectLocality read_subject_locality(yyjson_val *value) {
    SubjectLocality locality;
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

// The context of an authentication statement.
static AuthnContext read_authn_context(yyjson_val *value) {
    AuthnContext context;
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

// An item of `authn_statements`.
static AuthnStatementInput read_authn_statement(yyjson_val *value) {
    AuthnStatementInput statement;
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
    // With no class and no declaration the class is "unspecified".
    if (!statement.context.class_ref.has_value() && !statement.context.decl_ref.has_value()) {
        statement.context.class_ref = DEFAULT_AUTHN_CONTEXT_CLASS;
    }
    return statement;
}

// An item of `assertions`.
static AssertionInput read_assertion(yyjson_val *value) {
    AssertionInput assertion = {
        .conditions =
            {
                .lifetime_seconds = DEFAULT_LIFETIME_SECONDS,
                .not_before_skew_seconds = DEFAULT_NOT_BEFORE_SKEW_SECONDS,
            },
    };
    Members members = expect_members(value, "assertions");
    while (members.next()) {
        if (members.take("subject")) {
            assertion.subject = read_subject(members.value);
        } else if (members.take("conditions")) {
            assertion.conditions = read_conditions(members.value);
        } else if (members.take("authn_statements")) {
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                assertion.authn_statements.push_back(read_authn_statement(item));
            }
        } else if (members.take("attributes")) {
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                assertion.attributes.push_back(read_attribute(item));
            }
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("subject");
    return assertion;
}

// The audiences of the conditions of an assertion, after the read of all the parameters:
// `sp` is the default audience.
static void check_audiences(ConditionsInput &conditions, const std::string &sp) {
    for (const std::vector<std::string> &restriction : conditions.audiences) {
        if (restriction.empty()) {
            throw invalid_params("wrong_type", "an item of audiences must be a list of entity IDs");
        }
    }
    if (conditions.audiences.empty()) {
        conditions.audiences = {{sp}};
    }
}

ResponseCreateParams decode_response_create_params(const std::string &line) {
    Params params = read_params(line);
    // The status "success" if the request has no status.
    ResponseCreateParams result = {.status = {.code = STATUS_SUCCESS}};
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("sp")) {
            result.sp = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else if (members.take("destination")) {
            result.destination = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("in_response_to")) {
            result.in_response_to = expect_text(members.value, members.name, MAX_SIGNED_ID_BYTES);
        } else if (members.take("status")) {
            result.status = read_status(members.value);
        } else if (members.take("assertions")) {
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                result.assertions.push_back(read_assertion(item));
            }
        } else if (members.take("extensions")) {
            result.extensions = read_elements(members.value, members.name);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("sp");
    for (AssertionInput &assertion : result.assertions) {
        check_audiences(assertion.conditions, result.sp);
    }
    return result;
}

} // namespace json
