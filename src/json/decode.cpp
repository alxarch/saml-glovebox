#include "decode.hpp"

#include "../handles.hpp"
#include "../limits.hpp"
#include "../refusal.hpp"
#include "../times.hpp"
#include "../words.hpp"
#include "params.hpp"

namespace json {

// Each function reads one JSON object of a request into one struct of types.hpp, and
// examines the JSON: a member that the shape does not have, a value of a wrong type, a
// text or a number out of its limits, and a missing member that is necessary. For each of
// these it throws the Refusal "invalid_params".
//
// The functions examine the form of the values. The rules for what a value means (for
// example: a name must be an XML name) are in the functions that use the structs.
//
// The functions also set the default of each member that the request does not have, as
// openrpc.json tells. The methods do not decide what a missing member means.

// ---- Defaults of the parameters ----

// The lifetime of a subject confirmation and of the conditions of an assertion.
static constexpr int64_t DEFAULT_LIFETIME_SECONDS = 300;
// The time before the present time in the NotBefore of the conditions.
static constexpr int64_t DEFAULT_NOT_BEFORE_SKEW_SECONDS = 0;
// The class of an authentication context with no class and no declaration.
static constexpr char DEFAULT_AUTHN_CONTEXT_CLASS[] =
    "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

// ---- Small helpers ----

// A text member that the object does not always have. A member that is there must not be
// empty and must not have more than `max_bytes`.
static std::optional<std::string> optional_member(yyjson_val *object, const std::string &name,
                                                  size_t max_bytes) {
    return optional_text(object, name, max_bytes);
}

// A text member that must be there, with 1 to `max_bytes` bytes.
static std::string required_member(yyjson_val *object, const std::string &name, size_t max_bytes) {
    std::string text = require_text(object, name);
    if (text.empty() || text.size() > max_bytes) {
        throw invalid_params("out_of_range",
                             "the length of the parameter is not permitted: " + name);
    }
    return text;
}

// The binding of a request, or nothing if the request names none.
static std::optional<Binding> decode_binding(yyjson_val *params) {
    std::optional<std::string> text = optional_text(params, "binding", 16);
    if (!text.has_value()) {
        return std::nullopt;
    }
    std::optional<Binding> binding = binding_from_text(text.value());
    if (!binding.has_value()) {
        throw invalid_params("binding", "the binding must be redirect or post");
    }
    return binding;
}

// ---- The shapes of SAML data ----

// The text of a member of an element object, or "" if the object does not have the member.
static std::string element_member(yyjson_val *object, const char *name) {
    yyjson_val *value = yyjson_obj_get(object, name);
    if (value == nullptr) {
        return "";
    }
    if (!yyjson_is_str(value)) {
        throw invalid_params("wrong_type",
                             std::string("a member of an element must be text: ") + name);
    }
    return std::string(yyjson_get_str(value), yyjson_get_len(value));
}

// The shape `Element` of the API. The function calls itself for each level: the depth of the JSON
// of a request has a limit.
static CallerElement decode_element(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw invalid_params("element", "an element must be a JSON object");
    }
    yyjson_obj_iter members = yyjson_obj_iter_with(value);
    for (;;) {
        yyjson_val *key = yyjson_obj_iter_next(&members);
        if (key == nullptr) {
            break;
        }
        std::string member = yyjson_get_str(key);
        if (member != "namespace" && member != "name" && member != "attributes" &&
            member != "children") {
            throw invalid_params("element", "an element has a member that is not known");
        }
    }

    CallerElement element = {
        .namespace_uri = element_member(value, "namespace"),
        .name = element_member(value, "name"),
    };

    yyjson_val *attributes = yyjson_obj_get(value, "attributes");
    if (attributes != nullptr && !yyjson_is_arr(attributes)) {
        throw invalid_params("element", "the attributes of an element must be a list");
    }
    for (yyjson_val *item : array_items(attributes)) {
        if (!yyjson_is_obj(item)) {
            throw invalid_params("element", "an attribute must be a JSON object");
        }
        // The namespace is necessary, "" for none, as the result gives it.
        if (yyjson_obj_get(item, "namespace") == nullptr) {
            throw invalid_params("missing_parameter",
                                 "an attribute of an element must have a namespace");
        }
        ElementAttribute attribute = {
            .name = element_member(item, "name"),
            .value = element_member(item, "value"),
        };
        std::string attribute_namespace = element_member(item, "namespace");
        if (!attribute_namespace.empty()) {
            attribute.namespace_uri = attribute_namespace;
        }
        element.attributes.push_back(attribute);
    }

    yyjson_val *children = yyjson_obj_get(value, "children");
    if (children != nullptr && !yyjson_is_arr(children)) {
        throw invalid_params("element", "the children of an element must be a list");
    }
    for (yyjson_val *item : array_items(children)) {
        if (yyjson_is_str(item)) {
            element.children.push_back(
                CallerText{.text = std::string(yyjson_get_str(item), yyjson_get_len(item))});
        } else {
            element.children.push_back(std::make_shared<CallerElement>(decode_element(item)));
        }
    }
    return element;
}

// The member `name` of the object as a list of elements. Empty if the member is not there.
static std::vector<CallerElement> decode_elements(yyjson_val *object, const std::string &name) {
    std::vector<CallerElement> elements;
    for (yyjson_val *item : array_items(optional_array(object, name))) {
        elements.push_back(decode_element(item));
    }
    return elements;
}

// The shape `NameId`.
static NameId decode_name_id(yyjson_val *value) {
    allow_params(value,
                 {"value", "format", "name_qualifier", "sp_name_qualifier", "sp_provided_id"});
    NameId name_id = {
        .value = required_member(value, "value", MAX_PARAM_TEXT_BYTES),
        .format = optional_member(value, "format", MAX_PARAM_TEXT_BYTES),
        .name_qualifier = optional_member(value, "name_qualifier", MAX_PARAM_TEXT_BYTES),
        .sp_name_qualifier = optional_member(value, "sp_name_qualifier", MAX_PARAM_TEXT_BYTES),
        .sp_provided_id = optional_member(value, "sp_provided_id", MAX_PARAM_TEXT_BYTES),
    };
    return name_id;
}

// The shape `AttributeValue`: text, null, or an object with one of three forms.
static AttributeValue decode_attribute_value(yyjson_val *value) {
    if (yyjson_is_str(value)) {
        return AttributeText{
            .text = std::string(yyjson_get_str(value), yyjson_get_len(value)),
        };
    }
    if (yyjson_is_null(value)) {
        return AttributeNil{};
    }
    if (!yyjson_is_obj(value)) {
        throw invalid_params("attribute_value",
                             "a value of an attribute has a form that is not known");
    }
    yyjson_val *name_id = optional_object(value, "name_id");
    yyjson_val *element = optional_object(value, "element");
    yyjson_val *type = optional_object(value, "type");
    if (name_id != nullptr) {
        allow_params(value, {"name_id"});
        return AttributeNameId{.name_id = decode_name_id(name_id)};
    }
    if (element != nullptr) {
        allow_params(value, {"element"});
        return AttributeElement{.element = decode_element(element)};
    }
    if (type != nullptr) {
        allow_params(value, {"type", "text"});
        allow_params(type, {"namespace", "name"});
        TypeName type_name = {
            .namespace_uri = required_member(type, "namespace", MAX_PARAM_TEXT_BYTES),
            .name = required_member(type, "name", MAX_PARAM_TEXT_BYTES),
        };
        return AttributeTyped{.type = type_name, .text = require_text(value, "text")};
    }
    throw invalid_params("attribute_value", "a value of an attribute has a form that is not known");
}

// The shape `Attribute`.
static Attribute decode_attribute(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw invalid_params("wrong_type", "an attribute must be an object");
    }
    allow_params(value, {"name", "name_format", "friendly_name", "values"});
    Attribute attribute = {
        .name = required_member(value, "name", MAX_PARAM_TEXT_BYTES),
        .name_format = optional_member(value, "name_format", MAX_PARAM_TEXT_BYTES),
        .friendly_name = optional_member(value, "friendly_name", MAX_PARAM_TEXT_BYTES),
    };
    for (yyjson_val *item : array_items(optional_array(value, "values"))) {
        attribute.values.push_back(decode_attribute_value(item));
    }
    return attribute;
}

// The member `status` of the parameters, in the shape `Status`. The status "success" if it
// is not there.
static Status decode_status(yyjson_val *params) {
    yyjson_val *value = optional_object(params, "status");
    if (value == nullptr) {
        return {.code = STATUS_SUCCESS};
    }
    allow_params(value, {"code", "sub_codes", "message", "detail"});
    Status status = {
        .code = required_member(value, "code", MAX_PARAM_TEXT_BYTES),
        .sub_codes = optional_texts(value, "sub_codes", MAX_PARAM_TEXT_BYTES),
        .message = optional_member(value, "message", MAX_PARAM_TEXT_BYTES),
    };
    std::vector<CallerElement> detail = decode_elements(value, "detail");
    if (!detail.empty()) {
        status.detail = detail;
    }
    return status;
}

// The context of an authentication statement of response.create. With no class and no
// declaration the class is "unspecified".
static AuthnContext decode_authn_context(yyjson_val *value) {
    allow_params(value, {"class_ref", "decl_ref", "authenticating_authorities"});
    AuthnContext context = {
        .class_ref = optional_member(value, "class_ref", MAX_PARAM_TEXT_BYTES),
        .decl_ref = optional_member(value, "decl_ref", MAX_PARAM_TEXT_BYTES),
    };
    if (!context.class_ref.has_value() && !context.decl_ref.has_value()) {
        context.class_ref = DEFAULT_AUTHN_CONTEXT_CLASS;
    }
    context.authenticating_authorities =
        optional_texts(value, "authenticating_authorities", MAX_ENTITY_ID_BYTES);
    return context;
}

static ProxyRestriction decode_proxy_restriction(yyjson_val *value) {
    allow_params(value, {"count", "audiences"});
    ProxyRestriction proxy = {
        .count = optional_integer(value, "count", 0, 1000),
        .audiences = optional_texts(value, "audiences", MAX_ENTITY_ID_BYTES),
    };
    return proxy;
}

// ---- authn_request.create ----

// The member `options` of authn_request.create.
static AuthnRequestDetails decode_authn_request_options(yyjson_val *options) {
    allow_params(options, {"force_authn", "is_passive", "provider_name", "name_id_policy",
                           "requested_authn_context", "scoping", "subject_name_id",
                           "attribute_consuming_service_index", "assertion_consumer_service_index",
                           "extensions", "eidas"});
    AuthnRequestDetails details = {
        .force_authn = optional_bool(options, "force_authn"),
        .is_passive = optional_bool(options, "is_passive"),
        .provider_name = optional_member(options, "provider_name", MAX_PARAM_TEXT_BYTES),
    };
    details.assertion_consumer_service_index =
        optional_integer(options, "assertion_consumer_service_index", 0, 65535);
    details.attribute_consuming_service_index =
        optional_integer(options, "attribute_consuming_service_index", 0, 65535);
    details.extensions = decode_elements(options, "extensions");

    yyjson_val *subject_name_id = optional_object(options, "subject_name_id");
    if (subject_name_id != nullptr) {
        details.subject_name_id = decode_name_id(subject_name_id);
    }

    yyjson_val *policy = optional_object(options, "name_id_policy");
    if (policy != nullptr) {
        allow_params(policy, {"format", "sp_name_qualifier", "allow_create"});
        NameIdPolicy name_id_policy;
        name_id_policy.format = optional_member(policy, "format", MAX_PARAM_TEXT_BYTES);
        name_id_policy.sp_name_qualifier =
            optional_member(policy, "sp_name_qualifier", MAX_PARAM_TEXT_BYTES);
        name_id_policy.allow_create = optional_bool(policy, "allow_create");
        details.name_id_policy = name_id_policy;
    }

    yyjson_val *context = optional_object(options, "requested_authn_context");
    if (context != nullptr) {
        allow_params(context, {"comparison", "class_refs", "decl_refs"});
        // No comparison in the request: the message gets no Comparison attribute.
        std::optional<std::string> word = optional_text(context, "comparison", 16);
        std::optional<Comparison> comparison;
        if (word.has_value()) {
            comparison = comparison_from_text(word.value());
            if (!comparison.has_value()) {
                throw invalid_params("comparison", "the comparison is not known");
            }
        }
        RequestedAuthnContext requested = {
            .comparison = comparison,
            .class_refs = optional_texts(context, "class_refs", MAX_PARAM_TEXT_BYTES),
            .decl_refs = optional_texts(context, "decl_refs", MAX_PARAM_TEXT_BYTES),
        };
        details.requested_authn_context = requested;
    }

    yyjson_val *scoping_value = optional_object(options, "scoping");
    if (scoping_value != nullptr) {
        allow_params(scoping_value, {"proxy_count", "idp_list", "requester_ids"});
        Scoping scoping;
        scoping.proxy_count = optional_integer(scoping_value, "proxy_count", 0, 1000);
        for (yyjson_val *provider : array_items(optional_array(scoping_value, "idp_list"))) {
            if (!yyjson_is_obj(provider)) {
                throw invalid_params("wrong_type", "an item of idp_list must be an object");
            }
            allow_params(provider, {"provider_id", "name", "loc"});
            IdpEntry entry = {
                .provider_id = required_member(provider, "provider_id", MAX_ENTITY_ID_BYTES),
                .name = optional_member(provider, "name", MAX_PARAM_TEXT_BYTES),
                .loc = optional_member(provider, "loc", MAX_PARAM_TEXT_BYTES),
            };
            scoping.idp_list.push_back(entry);
        }
        scoping.requester_ids = optional_texts(scoping_value, "requester_ids", MAX_ENTITY_ID_BYTES);
        details.scoping = scoping;
    }

    yyjson_val *eidas = optional_object(options, "eidas");
    if (eidas != nullptr) {
        allow_params(eidas, {"sp_type", "requested_attributes"});
        EidasRequest request;
        std::optional<std::string> sp_type = optional_text(eidas, "sp_type", 16);
        if (sp_type.has_value()) {
            std::optional<SpType> parsed = sp_type_from_text(sp_type.value());
            if (!parsed.has_value()) {
                throw invalid_params("sp_type", "sp_type must be public or private");
            }
            request.sp_type = parsed;
        }
        yyjson_val *attributes = optional_array(eidas, "requested_attributes");
        if (attributes == nullptr) {
            throw invalid_params("requested_attributes", "requested_attributes is necessary");
        }
        for (yyjson_val *item : array_items(attributes)) {
            if (!yyjson_is_obj(item)) {
                throw invalid_params("requested_attributes",
                                     "each requested attribute must be an object");
            }
            allow_params(item, {"name", "is_required"});
            EidasRequestedAttribute attribute = {
                .name = required_member(item, "name", MAX_PARAM_TEXT_BYTES),
                .is_required = false,
            };
            std::optional<bool> is_required = optional_bool(item, "is_required");
            if (!is_required.has_value()) {
                throw invalid_params("is_required", "is_required is necessary");
            }
            attribute.is_required = is_required.value();
            for (const EidasRequestedAttribute &other : request.requested_attributes) {
                if (other.name == attribute.name) {
                    throw invalid_params("requested_attributes",
                                         "a requested attribute is named two times");
                }
            }
            request.requested_attributes.push_back(attribute);
        }
        if (request.requested_attributes.empty()) {
            throw invalid_params("requested_attributes",
                                 "at least one requested attribute is necessary");
        }
        details.eidas = request;
    }
    return details;
}

static AuthnRequestCreateParams authn_request_create_params(yyjson_val *params) {
    allow_params(params, {"idp", "binding", "relay_state", "options"});
    AuthnRequestCreateParams result = {
        .idp = required_member(params, "idp", MAX_ENTITY_ID_BYTES),
        .binding = decode_binding(params),
        .relay_state = optional_text(params, "relay_state", MAX_RELAY_STATE_BYTES).value_or(""),
        .options = decode_authn_request_options(optional_object(params, "options")),
    };
    return result;
}

// ---- response.create ----

// The shape `AssertionInput`. `sp` is the default audience.
static AssertionInput decode_assertion_input(yyjson_val *input, const std::string &sp) {
    if (!yyjson_is_obj(input)) {
        throw invalid_params("wrong_type", "an assertion must be an object");
    }
    allow_params(input, {"subject", "conditions", "authn_statements", "attributes"});
    AssertionInput assertion;

    yyjson_val *subject = optional_object(input, "subject");
    if (subject == nullptr) {
        throw invalid_params("missing_parameter", "an assertion must have a subject");
    }
    allow_params(subject, {"name_id", "confirmation"});
    yyjson_val *name_id = optional_object(subject, "name_id");
    if (name_id == nullptr) {
        throw invalid_params("missing_parameter", "a subject must have a name_id");
    }
    assertion.subject.name_id = decode_name_id(name_id);
    yyjson_val *confirmation = optional_object(subject, "confirmation");
    allow_params(confirmation, {"recipient", "lifetime_seconds", "address"});
    assertion.subject.confirmation.recipient =
        optional_text(confirmation, "recipient", MAX_PARAM_TEXT_BYTES).value_or("");
    assertion.subject.confirmation.lifetime_seconds =
        optional_integer(confirmation, "lifetime_seconds", 1, 3600)
            .value_or(DEFAULT_LIFETIME_SECONDS);
    assertion.subject.confirmation.address = optional_member(confirmation, "address", 256);

    yyjson_val *conditions = optional_object(input, "conditions");
    allow_params(conditions, {"lifetime_seconds", "not_before_skew_seconds", "audiences",
                              "one_time_use", "proxy_restriction"});
    assertion.conditions.not_before_skew_seconds =
        optional_integer(conditions, "not_before_skew_seconds", 0, 600)
            .value_or(DEFAULT_NOT_BEFORE_SKEW_SECONDS);
    assertion.conditions.lifetime_seconds =
        optional_integer(conditions, "lifetime_seconds", 1, 86400)
            .value_or(DEFAULT_LIFETIME_SECONDS);
    for (yyjson_val *item : array_items(optional_array(conditions, "audiences"))) {
        if (!yyjson_is_arr(item) || yyjson_arr_size(item) == 0) {
            throw invalid_params("wrong_type", "an item of audiences must be a list of entity IDs");
        }
        std::vector<std::string> restriction;
        for (yyjson_val *audience : array_items(item)) {
            if (!yyjson_is_str(audience)) {
                throw invalid_params("wrong_type", "an audience must be text");
            }
            restriction.push_back(std::string(yyjson_get_str(audience), yyjson_get_len(audience)));
        }
        assertion.conditions.audiences.push_back(restriction);
    }
    if (assertion.conditions.audiences.empty()) {
        assertion.conditions.audiences = {{sp}};
    }
    assertion.conditions.one_time_use = optional_bool(conditions, "one_time_use").value_or(false);
    yyjson_val *proxy = optional_object(conditions, "proxy_restriction");
    if (proxy != nullptr) {
        assertion.conditions.proxy_restriction = decode_proxy_restriction(proxy);
    }

    for (yyjson_val *item : array_items(optional_array(input, "authn_statements"))) {
        if (!yyjson_is_obj(item)) {
            throw invalid_params("wrong_type", "an authentication statement must be an object");
        }
        allow_params(item, {"authn_instant", "session_index", "session_lifetime_seconds", "context",
                            "subject_locality"});
        AuthnStatementInput statement = {
            .authn_instant = required_member(item, "authn_instant", 64),
            .session_index = optional_text(item, "session_index", 256).value_or(""),
        };
        statement.session_lifetime_seconds =
            optional_integer(item, "session_lifetime_seconds", 1, 31536000);
        yyjson_val *locality = optional_object(item, "subject_locality");
        if (locality != nullptr) {
            allow_params(locality, {"address", "dns_name"});
            SubjectLocality subject_locality = {
                .address = optional_member(locality, "address", 256),
                .dns_name = optional_member(locality, "dns_name", 256),
            };
            statement.subject_locality = subject_locality;
        }
        statement.context = decode_authn_context(optional_object(item, "context"));
        assertion.authn_statements.push_back(statement);
    }

    for (yyjson_val *item : array_items(optional_array(input, "attributes"))) {
        assertion.attributes.push_back(decode_attribute(item));
    }
    return assertion;
}

static ResponseCreateParams response_create_params(yyjson_val *params) {
    allow_params(params,
                 {"sp", "destination", "in_response_to", "status", "assertions", "extensions"});
    ResponseCreateParams result = {
        .sp = required_member(params, "sp", MAX_ENTITY_ID_BYTES),
        .destination = optional_text(params, "destination", MAX_PARAM_TEXT_BYTES).value_or(""),
        .in_response_to = optional_text(params, "in_response_to", MAX_SIGNED_ID_BYTES).value_or(""),
        .status = decode_status(params),
        .extensions = decode_elements(params, "extensions"),
    };
    for (yyjson_val *input : array_items(optional_array(params, "assertions"))) {
        result.assertions.push_back(decode_assertion_input(input, result.sp));
    }
    return result;
}

// ---- The logout create methods ----

static LogoutRequestCreateParams logout_request_create_params(yyjson_val *params) {
    allow_params(params,
                 {"peer", "name_id", "session_indexes", "reason", "binding", "relay_state"});
    LogoutRequestCreateParams result = {
        .peer = required_member(params, "peer", MAX_ENTITY_ID_BYTES),
        .binding = decode_binding(params),
        .relay_state = optional_text(params, "relay_state", MAX_RELAY_STATE_BYTES).value_or(""),
    };
    yyjson_val *name_id = optional_object(params, "name_id");
    if (name_id == nullptr) {
        throw invalid_params("missing_parameter", "a necessary parameter is missing: name_id");
    }
    result.name_id = decode_name_id(name_id);
    result.reason = optional_member(params, "reason", MAX_PARAM_TEXT_BYTES);
    result.session_indexes = optional_texts(params, "session_indexes", 256);
    return result;
}

static LogoutResponseCreateParams logout_response_create_params(yyjson_val *params) {
    allow_params(params, {"peer", "in_response_to", "status", "binding", "relay_state"});
    LogoutResponseCreateParams result = {
        .peer = required_member(params, "peer", MAX_ENTITY_ID_BYTES),
        .in_response_to = required_member(params, "in_response_to", MAX_SIGNED_ID_BYTES),
        .status = decode_status(params),
        .binding = decode_binding(params),
        .relay_state = optional_text(params, "relay_state", MAX_RELAY_STATE_BYTES).value_or(""),
    };
    return result;
}

// ---- The verify methods ----

// The parameter `require.authn_context`: the level of assurance that the response must
// prove. The object is necessary, and it has only its own members.
static AuthnContextRequirement decode_authn_context_requirement(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw invalid_params("authn_context", "authn_context must be an object");
    }
    allow_params(value, {"comparison", "class_refs"});
    AuthnContextRequirement result;
    std::optional<std::string> comparison = optional_text(value, "comparison", 16);
    if (comparison.has_value()) {
        std::optional<Comparison> parsed = comparison_from_text(comparison.value());
        if (!parsed.has_value()) {
            throw invalid_params("authn_context", "the comparison must be exact or minimum");
        }
        result.comparison = parsed.value();
    }
    result.class_refs = optional_texts(value, "class_refs", MAX_PARAM_TEXT_BYTES);
    if (result.class_refs.empty()) {
        throw invalid_params("authn_context", "class_refs is necessary");
    }
    return result;
}

// The parameter `require`: an object whose member `mode` selects its shape. It is
// necessary, and each shape has only its own members.
static Requirement decode_requirement(yyjson_val *params) {
    yyjson_val *value = optional_object(params, "require");
    if (value == nullptr) {
        throw invalid_params("missing_parameter", "a necessary parameter is missing: require");
    }
    std::string mode = required_member(value, "mode", 16);
    if (mode == "solicited") {
        allow_params(value, {"mode", "request_id", "issuer", "recipient", "force_authn_since",
                             "authn_context", "required_attributes"});
        std::optional<std::string> force_authn_since =
            optional_member(value, "force_authn_since", MAX_PARAM_TEXT_BYTES);
        if (force_authn_since.has_value() &&
            !parse_utc_time(force_authn_since.value()).has_value()) {
            throw invalid_params("force_authn_since", "force_authn_since is not a time in UTC");
        }
        Solicited solicited = {
            .request_id = required_member(value, "request_id", MAX_SIGNED_ID_BYTES),
            .issuer = required_member(value, "issuer", MAX_ENTITY_ID_BYTES),
            .recipient = required_member(value, "recipient", MAX_PARAM_TEXT_BYTES),
            .force_authn_since = force_authn_since,
            .authn_context = std::nullopt,
            .required_attributes = std::nullopt,
        };
        yyjson_val *authn_context = yyjson_obj_get(value, "authn_context");
        if (authn_context != nullptr) {
            solicited.authn_context = decode_authn_context_requirement(authn_context);
        }
        yyjson_val *required = yyjson_obj_get(value, "required_attributes");
        if (required != nullptr) {
            std::vector<std::string> names =
                optional_texts(value, "required_attributes", MAX_PARAM_TEXT_BYTES);
            if (names.empty()) {
                throw invalid_params("required_attributes", "required_attributes is not empty");
            }
            solicited.required_attributes = names;
        }
        return solicited;
    }
    if (mode == "unsolicited") {
        allow_params(value,
                     {"mode", "issuer", "recipient", "authn_context", "required_attributes"});
        Unsolicited unsolicited = {
            .issuer = optional_text(value, "issuer", MAX_ENTITY_ID_BYTES).value_or(""),
            .recipient = required_member(value, "recipient", MAX_PARAM_TEXT_BYTES),
            .authn_context = std::nullopt,
            .required_attributes = std::nullopt,
        };
        yyjson_val *authn_context = yyjson_obj_get(value, "authn_context");
        if (authn_context != nullptr) {
            unsolicited.authn_context = decode_authn_context_requirement(authn_context);
        }
        yyjson_val *required = yyjson_obj_get(value, "required_attributes");
        if (required != nullptr) {
            std::vector<std::string> names =
                optional_texts(value, "required_attributes", MAX_PARAM_TEXT_BYTES);
            if (names.empty()) {
                throw invalid_params("required_attributes", "required_attributes is not empty");
            }
            unsolicited.required_attributes = names;
        }
        return unsolicited;
    }
    throw invalid_params("mode", "the mode of require must be solicited or unsolicited");
}

// The parameter `message`: an object whose member `binding` selects its shape. It is
// necessary, and each shape has only its own member. `redirect_permitted` is false for a
// method whose message has only the binding "post".
static MessageInput decode_message(yyjson_val *params, bool redirect_permitted) {
    yyjson_val *value = optional_object(params, "message");
    if (value == nullptr) {
        throw invalid_params("missing_parameter", "a necessary parameter is missing: message");
    }
    std::string binding = required_member(value, "binding", 16);
    if (binding == "post") {
        allow_params(value, {"binding", "encoded"});
        PostInput post = {.encoded = require_text(value, "encoded")};
        return post;
    }
    if (binding == "redirect" && redirect_permitted) {
        allow_params(value, {"binding", "query"});
        RedirectInput redirect = {.query = require_text(value, "query")};
        return redirect;
    }
    throw invalid_params("binding", "the method does not accept a message with this binding");
}

static ResponseVerifyParams response_verify_params(yyjson_val *params) {
    allow_params(params, {"message", "require"});
    ResponseVerifyParams result = {
        .message = std::get<PostInput>(decode_message(params, false)),
        .requirement = decode_requirement(params),
    };
    return result;
}

static AuthnRequestDecodeParams authn_request_decode_params(yyjson_val *params) {
    allow_params(params, {"message"});
    AuthnRequestDecodeParams result = {.message = decode_message(params, true)};
    return result;
}

static LogoutRequestVerifyParams logout_request_verify_params(yyjson_val *params) {
    allow_params(params, {"message", "issuer"});
    LogoutRequestVerifyParams result = {
        .message = decode_message(params, true),
        .issuer = required_member(params, "issuer", MAX_ENTITY_ID_BYTES),
    };
    return result;
}

static LogoutResponseVerifyParams logout_response_verify_params(yyjson_val *params) {
    allow_params(params, {"message", "request_id", "issuer"});
    LogoutResponseVerifyParams result = {
        .message = decode_message(params, true),
        .request_id = required_member(params, "request_id", MAX_SIGNED_ID_BYTES),
        .issuer = required_member(params, "issuer", MAX_ENTITY_ID_BYTES),
    };
    return result;
}

// ---- metadata.describe ----

static MetadataDescribeParams metadata_describe_params(yyjson_val *params) {
    allow_params(params, {"entity", "role", "extension_names"});
    MetadataDescribeParams result = {
        .entity = required_member(params, "entity", MAX_ENTITY_ID_BYTES),
    };
    std::optional<std::string> role = optional_text(params, "role", 16);
    if (role.has_value()) {
        result.role = role_from_text(role.value());
        if (!result.role.has_value()) {
            throw invalid_params("role", "the role must be sp or idp");
        }
    }
    yyjson_val *names = optional_array(params, "extension_names");
    // yyjson_arr_size gives 0 for nullptr: no parameter.
    if (yyjson_arr_size(names) > MAX_EXTENSION_NAMES) {
        throw invalid_params("out_of_range", "the parameter has too many items: extension_names");
    }
    for (yyjson_val *item : array_items(names)) {
        if (!yyjson_is_obj(item)) {
            throw invalid_params("wrong_type", "an item of extension_names must be an object");
        }
        allow_params(item, {"namespace", "name"});
        ExtensionName name = {
            // "" is the name of an element with no namespace.
            .namespace_uri = require_text(item, "namespace"),
            .name = required_member(item, "name", MAX_PARAM_TEXT_BYTES),
        };
        if (name.namespace_uri.size() > MAX_PARAM_TEXT_BYTES) {
            throw invalid_params("out_of_range",
                                 "the length of the parameter is not permitted: namespace");
        }
        result.extension_names.push_back(name);
    }
    return result;
}

// ---- The parameters of a request line ----

// The parsed request line and its `params` object, or nullptr if the request has none.
struct ParamsDocument {
    JsonDoc document;
    yyjson_val *params = nullptr;
};

// The `params` of a request line that json::read_request checked.
static ParamsDocument params_document(const std::string &line) {
    ParamsDocument read;
    read.document.reset(yyjson_read(line.data(), line.size(), 0));
    if (read.document == nullptr) {
        throw parse_error("not_json", "the line is not JSON");
    }
    read.params = yyjson_obj_get(yyjson_doc_get_root(read.document.get()), "params");
    return read;
}

ResponseVerifyParams decode_response_verify_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    return response_verify_params(read.params);
}

AuthnRequestDecodeParams decode_authn_request_decode_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    return authn_request_decode_params(read.params);
}

LogoutRequestVerifyParams decode_logout_request_verify_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    return logout_request_verify_params(read.params);
}

LogoutResponseVerifyParams decode_logout_response_verify_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    return logout_response_verify_params(read.params);
}

AuthnRequestCreateParams decode_authn_request_create_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    return authn_request_create_params(read.params);
}

ResponseCreateParams decode_response_create_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    return response_create_params(read.params);
}

LogoutRequestCreateParams decode_logout_request_create_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    return logout_request_create_params(read.params);
}

LogoutResponseCreateParams decode_logout_response_create_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    return logout_response_create_params(read.params);
}

MetadataDescribeParams decode_metadata_describe_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    return metadata_describe_params(read.params);
}

void decode_no_params(const std::string &line) {
    ParamsDocument read = params_document(line);
    allow_params(read.params, {});
}

} // namespace json
