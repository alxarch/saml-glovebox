// The shapes of SAML data in a result: an element, a name ID, a value of an attribute, a
// status, an assertion, and the members that each verified message has
// (results_reflect.hpp).
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <variant>
#include <vector>

#include "results_reflect.hpp"

namespace json {

template struct StructPart<NameIdOut>;
template struct StructPart<StatusOut>;
template struct StructPart<MetadataUseOut>;
template struct StructPart<EndpointOut>;

std::optional<bool> only_true(bool flag) {
    if (!flag) {
        return std::nullopt;
    }
    return true;
}

// A text that is only written if it is not empty.
static std::optional<std::string> unless_empty_text(const std::string &text) {
    if (text.empty()) {
        return std::nullopt;
    }
    return text;
}

ElementOut to_result(const CallerElement &element) {
    std::vector<ElementAttributeOut> attributes;
    for (const ElementAttribute &attribute : element.attributes) {
        attributes.push_back(ElementAttributeOut{
            .namespace_uri = attribute.namespace_uri.value_or(""),
            .name = attribute.name,
            .value = attribute.value,
        });
    }
    return ElementOut{
        .namespace_uri = element.namespace_uri,
        .name = element.name,
        .attributes = unless_empty(attributes),
        .children = unless_empty(element.children),
    };
}

NameIdOut to_result(const NameId &name_id) {
    return NameIdOut{
        .value = name_id.value,
        .format = name_id.format,
        .name_qualifier = name_id.name_qualifier,
        .sp_name_qualifier = name_id.sp_name_qualifier,
        .sp_provided_id = name_id.sp_provided_id,
    };
}

StatusOut to_result(const Status &status) {
    return StatusOut{
        .code = status.code,
        .sub_codes = unless_empty(status.sub_codes),
        .message = status.message,
        .detail = status.detail,
    };
}

MetadataUseOut to_result(const MetadataInfo &metadata) {
    return MetadataUseOut{
        .path = metadata.path,
        .valid_until = unless_empty_text(metadata.valid_until),
        .age_seconds = metadata.age_seconds,
    };
}

EndpointOut to_result(const Endpoint &endpoint) {
    return EndpointOut{
        .kind = std::string(endpoint_kind_text(endpoint.kind)),
        .binding = std::string(binding_uri(endpoint.binding)),
        .location = endpoint.location,
        .response_location = endpoint.response_location,
        .index = endpoint.index,
        .is_default = endpoint.is_default,
    };
}

ReplayContractOut to_result(const ReplayContract &contract) {
    return ReplayContractOut{
        .authority = contract.authority,
        .dialect = contract.dialect,
        .contract_version = contract.contract_version,
        .schema_version = contract.schema_version,
        .function_version = contract.function_version,
        .script_version = contract.script_version,
        .script_sha256 = contract.script_sha256,
    };
}

VerificationOut to_result(const Verification &verification) {
    VerificationOut result = {.metadata = to_result(verification.metadata)};
    for (const VerifiedSignature &signature : verification.signatures) {
        // "" for the signature of a query string, which has no digest algorithm.
        std::optional<std::string> digest;
        if (signature.digest.has_value()) {
            digest = std::string(digest_method_uri(signature.digest.value()));
        }
        result.signatures.push_back(SignatureOut{
            .element = signature.element,
            // The signature of a query string is for no element with an ID.
            .id = unless_empty_text(signature.id),
            .algorithm = std::string(signature_method_uri(signature.algorithm)),
            .digest = digest,
            .certificate_sha256 = signature.certificate_sha256,
        });
    }
    for (const RemovedElement &element : verification.removed) {
        result.removed.push_back(RemovedOut{
            .name = element.name,
            .id = unless_empty_text(element.id),
            .reason = std::string(signature_reason_text(element.reason)),
        });
    }
    return result;
}

// ---- An assertion ----

struct ConfirmationOut {
    std::string method;
    std::optional<std::string> recipient;
    std::optional<std::string> not_on_or_after;
    std::optional<std::string> not_before;
    std::optional<std::string> in_response_to;
    std::optional<std::string> address;
};

struct SubjectOut {
    std::optional<NameIdOut> name_id;
    std::optional<ConfirmationOut> confirmation;
};

struct ProxyRestrictionOut {
    std::optional<int64_t> count;
    std::vector<std::string> audiences;
};

struct ConditionsOut {
    std::optional<std::string> not_before;
    std::optional<std::string> not_on_or_after;
    std::vector<std::vector<std::string>> audiences;
    std::optional<bool> one_time_use;
    std::optional<ProxyRestrictionOut> proxy_restriction;
};

struct AuthnContextOut {
    std::optional<std::string> class_ref;
    std::optional<std::string> decl_ref;
    std::optional<std::vector<std::string>> authenticating_authorities;
};

struct SubjectLocalityOut {
    std::optional<std::string> address;
    std::optional<std::string> dns_name;
};

struct AuthnStatementOut {
    std::string authn_instant;
    std::optional<std::string> session_index;
    std::optional<std::string> session_not_on_or_after;
    std::optional<AuthnContextOut> context;
    std::optional<SubjectLocalityOut> subject_locality;
};

struct AttributeOut {
    std::string name;
    std::optional<std::string> name_format;
    std::optional<std::string> friendly_name;
    std::vector<AttributeValue> values;
};

struct AdviceOut {
    std::vector<std::string> assertion_id_refs;
    std::vector<std::string> assertion_uri_refs;
    std::vector<Assertion> assertions;
    std::vector<CallerElement> elements;
};

struct AssertionOut {
    std::string id;
    std::string issuer;
    std::string issue_instant;
    std::string covered_by;
    std::optional<bool> encrypted;
    std::optional<SubjectOut> subject;
    std::optional<ConditionsOut> conditions;
    std::optional<AdviceOut> advice;
    std::vector<AuthnStatementOut> authn_statements;
    std::vector<AttributeOut> attributes;
    std::vector<std::string> dropped;
    int64_t not_decrypted = 0;
};

static SubjectOut to_result(const Subject &subject) {
    SubjectOut result = {.name_id = to_result<NameIdOut>(subject.name_id)};
    if (subject.confirmation.has_value()) {
        const SubjectConfirmation &confirmation = subject.confirmation.value();
        result.confirmation = ConfirmationOut{
            .method = confirmation.method,
            .recipient = confirmation.recipient,
            .not_on_or_after = confirmation.not_on_or_after,
            .not_before = confirmation.not_before,
            .in_response_to = confirmation.in_response_to,
            .address = confirmation.address,
        };
    }
    return result;
}

static ConditionsOut to_result(const Conditions &conditions) {
    ConditionsOut result = {
        .not_before = conditions.not_before,
        .not_on_or_after = conditions.not_on_or_after,
        .audiences = conditions.audiences,
        .one_time_use = only_true(conditions.one_time_use),
    };
    if (conditions.proxy_restriction.has_value()) {
        result.proxy_restriction = ProxyRestrictionOut{
            .count = conditions.proxy_restriction.value().count,
            .audiences = conditions.proxy_restriction.value().audiences,
        };
    }
    return result;
}

static AuthnStatementOut to_result(const AuthnStatement &statement) {
    AuthnStatementOut result = {
        .authn_instant = statement.authn_instant,
        .session_index = statement.session_index,
        .session_not_on_or_after = statement.session_not_on_or_after,
    };
    if (statement.context.has_value()) {
        const AuthnContext &context = statement.context.value();
        result.context = AuthnContextOut{
            .class_ref = context.class_ref,
            .decl_ref = context.decl_ref,
            .authenticating_authorities = unless_empty(context.authenticating_authorities),
        };
    }
    if (statement.subject_locality.has_value()) {
        result.subject_locality = SubjectLocalityOut{
            .address = statement.subject_locality.value().address,
            .dns_name = statement.subject_locality.value().dns_name,
        };
    }
    return result;
}

static AssertionOut to_result(const Assertion &assertion) {
    AssertionOut result = {
        .id = assertion.id,
        .issuer = assertion.issuer,
        .issue_instant = assertion.issue_instant,
        .covered_by = std::string(covered_by_text(assertion.covered_by)),
        .encrypted = only_true(assertion.encrypted),
        .dropped = assertion.dropped,
        .not_decrypted = assertion.not_decrypted,
    };
    if (assertion.subject.has_value()) {
        result.subject = to_result(assertion.subject.value());
    }
    if (assertion.conditions.has_value()) {
        result.conditions = to_result(assertion.conditions.value());
    }
    if (assertion.advice.has_value()) {
        const Advice &advice = assertion.advice.value();
        result.advice = AdviceOut{
            .assertion_id_refs = advice.assertion_id_refs,
            .assertion_uri_refs = advice.assertion_uri_refs,
            .assertions = advice.assertions,
            .elements = advice.elements,
        };
    }
    for (const AuthnStatement &statement : assertion.authn_statements) {
        result.authn_statements.push_back(to_result(statement));
    }
    for (const Attribute &attribute : assertion.attributes) {
        result.attributes.push_back(AttributeOut{
            .name = attribute.name,
            .name_format = attribute.name_format,
            .friendly_name = attribute.friendly_name,
            .values = attribute.values,
        });
    }
    return result;
}

} // namespace json

namespace rfl::parsing {

void Parser<::json::ReflectReader, ::json::ReflectWriter, CallerElement,
            ::json::ReflectProcessors>::write(const ::json::ReflectWriter &writer,
                                              const CallerElement &element,
                                              const ::json::JsonObject &parent) {
    ::json::ReflectParser<::json::ElementOut>::write(writer, ::json::to_result(element), parent);
}

void Parser<::json::ReflectReader, ::json::ReflectWriter, CallerElement,
            ::json::ReflectProcessors>::write(const ::json::ReflectWriter &writer,
                                              const CallerElement &element,
                                              const ::json::JsonArray &parent) {
    ::json::ReflectParser<::json::ElementOut>::write(writer, ::json::to_result(element), parent);
}

void Parser<::json::ReflectReader, ::json::ReflectWriter, CallerElementChild,
            ::json::ReflectProcessors>::write(const ::json::ReflectWriter &writer,
                                              const CallerElementChild &child,
                                              const ::json::JsonArray &parent) {
    if (const CallerText *text = std::get_if<CallerText>(&child)) {
        ::json::ReflectParser<std::string>::write(writer, text->text, parent);
        return;
    }
    ::json::ReflectParser<CallerElement>::write(
        writer, *std::get<std::shared_ptr<CallerElement>>(child), parent);
}

// One case for each alternative of AttributeValue. A new alternative is a compile error
// here until it has a JSON form.
void Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeValue,
            ::json::ReflectProcessors>::write(const ::json::ReflectWriter &writer,
                                              const AttributeValue &value,
                                              const ::json::JsonArray &parent) {
    std::visit(
        [&writer, &parent](const auto &form) {
            using Form = std::remove_cvref_t<decltype(form)>;
            if constexpr (std::is_same_v<Form, AttributeText>) {
                ::json::ReflectParser<std::string>::write(writer, form.text, parent);
            } else if constexpr (std::is_same_v<Form, AttributeNil>) {
                Parent<::json::ReflectWriter>::add_null(writer, parent);
            } else if constexpr (std::is_same_v<Form, AttributeTyped>) {
                const ::json::TypedValueOut typed = {
                    .type = {.namespace_uri = form.type.namespace_uri, .name = form.type.name},
                    .text = form.text,
                };
                ::json::ReflectParser<::json::TypedValueOut>::write(writer, typed, parent);
            } else if constexpr (std::is_same_v<Form, AttributeNameId>) {
                const ::json::NameIdValueOut name_id = {.name_id = ::json::to_result(form.name_id)};
                ::json::ReflectParser<::json::NameIdValueOut>::write(writer, name_id, parent);
            } else {
                static_assert(std::is_same_v<Form, AttributeElement>);
                const ::json::ElementValueOut element = {.element = form.element};
                ::json::ReflectParser<::json::ElementValueOut>::write(writer, element, parent);
            }
        },
        value);
}

void Parser<::json::ReflectReader, ::json::ReflectWriter, Assertion,
            ::json::ReflectProcessors>::write(const ::json::ReflectWriter &writer,
                                              const Assertion &assertion,
                                              const ::json::JsonArray &parent) {
    ::json::ReflectParser<::json::AssertionOut>::write(writer, ::json::to_result(assertion),
                                                       parent);
}

} // namespace rfl::parsing
