// The shapes of SAML data in a result: an element, a name ID, a value of an attribute, a
// status, an assertion, and the members that each verified message has (results.hpp).
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "results.hpp"

namespace json {

void put_unsigned(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name, uint64_t number) {
    yyjson_mut_obj_add_uint(doc, object, name, number);
}

// ---- An element ----

// The text of a child that is text, or nullptr for a child that is an element.
static const CallerText *child_text(const CallerElementChild &child) {
    return std::get_if<CallerText>(&child);
}

// The function calls itself for each level: the depth of a document has a limit.
yyjson_mut_val *element_value(yyjson_mut_doc *doc, const CallerElement &element) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "namespace", element.namespace_uri);
    put_text(doc, object, "name", element.name);
    if (!element.attributes.empty()) {
        yyjson_mut_val *attributes = yyjson_mut_arr(doc);
        for (const ElementAttribute &attribute : element.attributes) {
            yyjson_mut_val *entry = yyjson_mut_obj(doc);
            // "" for no namespace, as for an element.
            put_text(doc, entry, "namespace", attribute.namespace_uri.value_or(""));
            put_text(doc, entry, "name", attribute.name);
            put_text(doc, entry, "value", attribute.value);
            yyjson_mut_arr_append(attributes, entry);
        }
        put_value(doc, object, "attributes", attributes);
    }
    if (!element.children.empty()) {
        yyjson_mut_val *children = yyjson_mut_arr(doc);
        for (const CallerElementChild &child : element.children) {
            const CallerText *text = child_text(child);
            if (text != nullptr) {
                yyjson_mut_arr_append(children, text_value(doc, text->text));
            } else {
                yyjson_mut_arr_append(
                    children, element_value(doc, *std::get<std::shared_ptr<CallerElement>>(child)));
            }
        }
        put_value(doc, object, "children", children);
    }
    return object;
}

yyjson_mut_val *elements_value(yyjson_mut_doc *doc, const std::vector<CallerElement> &elements) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const CallerElement &element : elements) {
        yyjson_mut_arr_append(array, element_value(doc, element));
    }
    return array;
}

void put_optional_elements(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                           const std::optional<std::vector<CallerElement>> &elements) {
    if (elements.has_value()) {
        put_value(doc, object, name, elements_value(doc, elements.value()));
    }
}

// ---- A name ID, a value of an attribute, a status, an endpoint ----

yyjson_mut_val *name_id_value(yyjson_mut_doc *doc, const NameId &name_id) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "value", name_id.value);
    put_optional_text(doc, object, "format", name_id.format);
    put_optional_text(doc, object, "name_qualifier", name_id.name_qualifier);
    put_optional_text(doc, object, "sp_name_qualifier", name_id.sp_name_qualifier);
    put_optional_text(doc, object, "sp_provided_id", name_id.sp_provided_id);
    return object;
}

// One overload for each alternative of AttributeValue. A new alternative is a compile
// error here until it has a JSON form.
struct AttributeValueJson {
    explicit AttributeValueJson(yyjson_mut_doc *value) : doc(value) {
    }

    yyjson_mut_val *operator()(const AttributeText &value) const {
        return text_value(doc, value.text);
    }
    yyjson_mut_val *operator()(const AttributeNil &) const {
        return yyjson_mut_null(doc);
    }
    yyjson_mut_val *operator()(const AttributeTyped &value) const {
        yyjson_mut_val *object = yyjson_mut_obj(doc);
        yyjson_mut_val *type = yyjson_mut_obj(doc);
        put_text(doc, type, "namespace", value.type.namespace_uri);
        put_text(doc, type, "name", value.type.name);
        put_value(doc, object, "type", type);
        put_text(doc, object, "text", value.text);
        return object;
    }
    yyjson_mut_val *operator()(const AttributeNameId &value) const {
        yyjson_mut_val *object = yyjson_mut_obj(doc);
        put_value(doc, object, "name_id", name_id_value(doc, value.name_id));
        return object;
    }
    yyjson_mut_val *operator()(const AttributeElement &value) const {
        yyjson_mut_val *object = yyjson_mut_obj(doc);
        put_value(doc, object, "element", element_value(doc, value.element));
        return object;
    }

    yyjson_mut_doc *doc;
};

// The shape `AttributeValue`: text, null, or an object with one of three forms.
static yyjson_mut_val *attribute_value_value(yyjson_mut_doc *doc, const AttributeValue &value) {
    return std::visit(AttributeValueJson(doc), value);
}

yyjson_mut_val *status_value(yyjson_mut_doc *doc, const Status &status) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "code", status.code);
    if (!status.sub_codes.empty()) {
        put_texts(doc, object, "sub_codes", status.sub_codes);
    }
    put_optional_text(doc, object, "message", status.message);
    put_optional_elements(doc, object, "detail", status.detail);
    return object;
}

yyjson_mut_val *metadata_use_value(yyjson_mut_doc *doc, const MetadataInfo &metadata) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "path", metadata.path);
    put_text(doc, object, "sha256", metadata.sha256);
    if (!metadata.valid_until.empty()) {
        put_text(doc, object, "valid_until", metadata.valid_until);
    }
    put_integer(doc, object, "age_seconds", metadata.age_seconds);
    return object;
}

yyjson_mut_val *endpoint_value(yyjson_mut_doc *doc, const Endpoint &endpoint) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "kind", endpoint_kind_text(endpoint.kind));
    put_text(doc, object, "binding", binding_uri(endpoint.binding));
    put_text(doc, object, "location", endpoint.location);
    put_optional_text(doc, object, "response_location", endpoint.response_location);
    put_optional_integer(doc, object, "index", endpoint.index);
    put_optional_bool(doc, object, "is_default", endpoint.is_default);
    return object;
}

// ---- The members that each verified message has ----

static yyjson_mut_val *signature_value(yyjson_mut_doc *doc, const VerifiedSignature &signature) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "element", signature.element);
    // The signature of a query string is for no element with an ID.
    if (!signature.id.empty()) {
        put_text(doc, object, "id", signature.id);
    }
    put_text(doc, object, "algorithm", signature_method_uri(signature.algorithm));
    // The signature of a query string has no digest algorithm.
    if (signature.digest.has_value()) {
        put_text(doc, object, "digest", digest_method_uri(signature.digest.value()));
    }
    put_text(doc, object, "certificate_sha256", signature.certificate_sha256);
    return object;
}

static yyjson_mut_val *removed_value(yyjson_mut_doc *doc, const RemovedElement &element) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "name", element.name);
    if (!element.id.empty()) {
        put_text(doc, object, "id", element.id);
    }
    put_text(doc, object, "reason", signature_reason_text(element.reason));
    return object;
}

void put_verification(yyjson_mut_doc *doc, yyjson_mut_val *object,
                      const Verification &verification) {
    yyjson_mut_val *signatures = yyjson_mut_arr(doc);
    for (const VerifiedSignature &signature : verification.signatures) {
        yyjson_mut_arr_append(signatures, signature_value(doc, signature));
    }
    put_value(doc, object, "signatures", signatures);
    yyjson_mut_val *removed = yyjson_mut_arr(doc);
    for (const RemovedElement &element : verification.removed) {
        yyjson_mut_arr_append(removed, removed_value(doc, element));
    }
    put_value(doc, object, "removed", removed);
    put_value(doc, object, "metadata", metadata_use_value(doc, verification.metadata));
}

void put_replay_contract(yyjson_mut_doc *doc, yyjson_mut_val *object,
                         const ReplayContract &contract) {
    put_text(doc, object, "authority", contract.authority);
    put_text(doc, object, "dialect", contract.dialect);
    put_integer(doc, object, "contract_version", contract.contract_version);
    put_optional_integer(doc, object, "schema_version", contract.schema_version);
    put_optional_integer(doc, object, "function_version", contract.function_version);
    put_optional_integer(doc, object, "script_version", contract.script_version);
    put_optional_text(doc, object, "script_sha256", contract.script_sha256);
}

// ---- An assertion ----

static yyjson_mut_val *confirmation_value(yyjson_mut_doc *doc,
                                          const SubjectConfirmation &confirmation) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "method", confirmation.method);
    put_optional_text(doc, object, "recipient", confirmation.recipient);
    put_optional_text(doc, object, "not_on_or_after", confirmation.not_on_or_after);
    put_optional_text(doc, object, "not_before", confirmation.not_before);
    put_optional_text(doc, object, "in_response_to", confirmation.in_response_to);
    put_optional_text(doc, object, "address", confirmation.address);
    return object;
}

static yyjson_mut_val *subject_value(yyjson_mut_doc *doc, const Subject &subject) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (subject.name_id.has_value()) {
        put_value(doc, object, "name_id", name_id_value(doc, subject.name_id.value()));
    }
    if (subject.confirmation.has_value()) {
        put_value(doc, object, "confirmation",
                  confirmation_value(doc, subject.confirmation.value()));
    }
    return object;
}

// `one_time_use` is only written if it is true.
static yyjson_mut_val *conditions_value(yyjson_mut_doc *doc, const Conditions &conditions) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "not_before", conditions.not_before);
    put_optional_text(doc, object, "not_on_or_after", conditions.not_on_or_after);
    yyjson_mut_val *audiences = yyjson_mut_arr(doc);
    for (const std::vector<std::string> &restriction : conditions.audiences) {
        yyjson_mut_arr_append(audiences, texts_value(doc, restriction));
    }
    put_value(doc, object, "audiences", audiences);
    if (conditions.one_time_use) {
        put_bool(doc, object, "one_time_use", true);
    }
    if (conditions.proxy_restriction.has_value()) {
        const ProxyRestriction &restriction = conditions.proxy_restriction.value();
        yyjson_mut_val *proxy = yyjson_mut_obj(doc);
        put_optional_integer(doc, proxy, "count", restriction.count);
        put_texts(doc, proxy, "audiences", restriction.audiences);
        put_value(doc, object, "proxy_restriction", proxy);
    }
    return object;
}

// `authenticating_authorities` is only written if it has an item.
static yyjson_mut_val *authn_context_value(yyjson_mut_doc *doc, const AuthnContext &context) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "class_ref", context.class_ref);
    put_optional_text(doc, object, "decl_ref", context.decl_ref);
    if (!context.authenticating_authorities.empty()) {
        put_texts(doc, object, "authenticating_authorities", context.authenticating_authorities);
    }
    return object;
}

static yyjson_mut_val *authn_statement_value(yyjson_mut_doc *doc, const AuthnStatement &statement) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "authn_instant", statement.authn_instant);
    put_optional_text(doc, object, "session_index", statement.session_index);
    put_optional_text(doc, object, "session_not_on_or_after", statement.session_not_on_or_after);
    if (statement.context.has_value()) {
        put_value(doc, object, "context", authn_context_value(doc, statement.context.value()));
    }
    if (statement.subject_locality.has_value()) {
        const SubjectLocality &locality = statement.subject_locality.value();
        yyjson_mut_val *subject_locality = yyjson_mut_obj(doc);
        put_optional_text(doc, subject_locality, "address", locality.address);
        put_optional_text(doc, subject_locality, "dns_name", locality.dns_name);
        put_value(doc, object, "subject_locality", subject_locality);
    }
    return object;
}

static yyjson_mut_val *attribute_value(yyjson_mut_doc *doc, const Attribute &attribute) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "name", attribute.name);
    put_optional_text(doc, object, "name_format", attribute.name_format);
    put_optional_text(doc, object, "friendly_name", attribute.friendly_name);
    yyjson_mut_val *values = yyjson_mut_arr(doc);
    for (const AttributeValue &value : attribute.values) {
        yyjson_mut_arr_append(values, attribute_value_value(doc, value));
    }
    put_value(doc, object, "values", values);
    return object;
}

// An assertion can have assertions in its advice.
static yyjson_mut_val *advice_value(yyjson_mut_doc *doc, const Advice &advice) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_texts(doc, object, "assertion_id_refs", advice.assertion_id_refs);
    put_texts(doc, object, "assertion_uri_refs", advice.assertion_uri_refs);
    put_value(doc, object, "assertions", assertions_value(doc, advice.assertions));
    put_value(doc, object, "elements", elements_value(doc, advice.elements));
    return object;
}

// The shape `Assertion`. `encrypted` is only written if it is true.
static yyjson_mut_val *assertion_value(yyjson_mut_doc *doc, const Assertion &assertion) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "id", assertion.id);
    put_text(doc, object, "issuer", assertion.issuer);
    put_text(doc, object, "issue_instant", assertion.issue_instant);
    put_text(doc, object, "covered_by", covered_by_text(assertion.covered_by));
    if (assertion.encrypted) {
        put_bool(doc, object, "encrypted", true);
    }
    if (assertion.subject.has_value()) {
        put_value(doc, object, "subject", subject_value(doc, assertion.subject.value()));
    }
    if (assertion.conditions.has_value()) {
        put_value(doc, object, "conditions", conditions_value(doc, assertion.conditions.value()));
    }
    if (assertion.advice.has_value()) {
        put_value(doc, object, "advice", advice_value(doc, assertion.advice.value()));
    }
    yyjson_mut_val *authn_statements = yyjson_mut_arr(doc);
    for (const AuthnStatement &statement : assertion.authn_statements) {
        yyjson_mut_arr_append(authn_statements, authn_statement_value(doc, statement));
    }
    put_value(doc, object, "authn_statements", authn_statements);
    yyjson_mut_val *attributes = yyjson_mut_arr(doc);
    for (const Attribute &attribute : assertion.attributes) {
        yyjson_mut_arr_append(attributes, attribute_value(doc, attribute));
    }
    put_value(doc, object, "attributes", attributes);
    put_integer(doc, object, "not_decrypted", assertion.not_decrypted);
    return object;
}

yyjson_mut_val *assertions_value(yyjson_mut_doc *doc, const std::vector<Assertion> &assertions) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const Assertion &assertion : assertions) {
        yyjson_mut_arr_append(array, assertion_value(doc, assertion));
    }
    return array;
}

static yyjson_mut_val *publication_info_value(yyjson_mut_doc *doc,
                                              const PublicationInfoParams &publication) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "publisher", publication.publisher);
    put_text_or_null(doc, object, "creation_instant", publication.creation_instant);
    put_text_or_null(doc, object, "publication_id", publication.publication_id);
    return object;
}

void put_publication_or_null(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                             const std::optional<PublicationInfoParams> &publication) {
    if (publication.has_value()) {
        put_value(doc, object, name, publication_info_value(doc, publication.value()));
    } else {
        put_value(doc, object, name, yyjson_mut_null(doc));
    }
}

} // namespace json
