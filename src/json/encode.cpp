#include <cstdint>

#include "encode.hpp"

namespace json {

// Each function makes the JSON of one struct of types.hpp. The names of the JSON members
// are the names of openrpc.json. A member of the type std::optional with no value is not
// in the JSON.

// ---- Small helpers: add one member to a JSON object ----

static void put_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                     const std::string &text) {
    yyjson_mut_obj_add_strncpy(doc, object, name, text.data(), text.size());
}

static void put_optional_text(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                              const std::optional<std::string> &text) {
    if (text.has_value()) {
        put_text(doc, object, name, text.value());
    }
}

static void put_optional_number(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                                const std::optional<int64_t> &number) {
    if (number.has_value()) {
        yyjson_mut_obj_add_int(doc, object, name, number.value());
    }
}

static void put_optional_bool(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                              const std::optional<bool> &value) {
    if (value.has_value()) {
        yyjson_mut_obj_add_bool(doc, object, name, value.value());
    }
}

// A list of texts as a JSON array.
static yyjson_mut_val *encode_texts(yyjson_mut_doc *doc, const std::vector<std::string> &texts) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const std::string &text : texts) {
        yyjson_mut_arr_add_strncpy(doc, array, text.data(), text.size());
    }
    return array;
}

static void put_texts(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                      const std::vector<std::string> &texts) {
    yyjson_mut_obj_add_val(doc, object, name, encode_texts(doc, texts));
}

// ---- The shapes of SAML data ----

// The function calls itself for each level: the depth of a document has a limit.
static yyjson_mut_val *encode_element(yyjson_mut_doc *doc, const CallerElement &element) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "namespace", element.namespace_uri);
    put_text(doc, object, "name", element.name);
    if (!element.attributes.empty()) {
        yyjson_mut_val *attributes = yyjson_mut_obj_add_arr(doc, object, "attributes");
        for (const ElementAttribute &attribute : element.attributes) {
            yyjson_mut_val *entry = yyjson_mut_arr_add_obj(doc, attributes);
            // "" for no namespace, as for an element.
            put_text(doc, entry, "namespace", attribute.namespace_uri.value_or(""));
            put_text(doc, entry, "name", attribute.name);
            put_text(doc, entry, "value", attribute.value);
        }
    }
    if (!element.children.empty()) {
        yyjson_mut_val *children = yyjson_mut_obj_add_arr(doc, object, "children");
        for (const CallerElementChild &child : element.children) {
            if (const CallerText *text = std::get_if<CallerText>(&child)) {
                yyjson_mut_arr_add_strncpy(doc, children, text->text.data(), text->text.size());
            } else {
                yyjson_mut_arr_append(
                    children,
                    encode_element(doc, *std::get<std::shared_ptr<CallerElement>>(child)));
            }
        }
    }
    return object;
}

static yyjson_mut_val *encode_elements(yyjson_mut_doc *doc,
                                       const std::vector<CallerElement> &elements) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const CallerElement &element : elements) {
        yyjson_mut_arr_append(array, encode_element(doc, element));
    }
    return array;
}

static void put_optional_elements(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                                  const std::optional<std::vector<CallerElement>> &elements) {
    if (elements.has_value()) {
        yyjson_mut_obj_add_val(doc, object, name, encode_elements(doc, elements.value()));
    }
}

static yyjson_mut_val *encode_name_id(yyjson_mut_doc *doc, const NameId &name_id) {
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
struct EncodeAttributeValue {
    explicit EncodeAttributeValue(yyjson_mut_doc *value) : doc(value) {
    }

    yyjson_mut_val *operator()(const AttributeText &value) const {
        return yyjson_mut_strncpy(doc, value.text.data(), value.text.size());
    }
    yyjson_mut_val *operator()(const AttributeNil &) const {
        return yyjson_mut_null(doc);
    }
    yyjson_mut_val *operator()(const AttributeTyped &value) const {
        yyjson_mut_val *object = yyjson_mut_obj(doc);
        yyjson_mut_val *type = yyjson_mut_obj_add_obj(doc, object, "type");
        put_text(doc, type, "namespace", value.type.namespace_uri);
        put_text(doc, type, "name", value.type.name);
        put_text(doc, object, "text", value.text);
        return object;
    }
    yyjson_mut_val *operator()(const AttributeNameId &value) const {
        yyjson_mut_val *object = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_val(doc, object, "name_id", encode_name_id(doc, value.name_id));
        return object;
    }
    yyjson_mut_val *operator()(const AttributeElement &value) const {
        yyjson_mut_val *object = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_val(doc, object, "element", encode_element(doc, value.element));
        return object;
    }

  private:
    yyjson_mut_doc *doc;
};

static yyjson_mut_val *encode_attribute_value(yyjson_mut_doc *doc, const AttributeValue &value) {
    return std::visit(EncodeAttributeValue(doc), value);
}

static yyjson_mut_val *encode_attribute(yyjson_mut_doc *doc, const Attribute &attribute) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "name", attribute.name);
    put_optional_text(doc, object, "name_format", attribute.name_format);
    put_optional_text(doc, object, "friendly_name", attribute.friendly_name);
    yyjson_mut_val *values = yyjson_mut_obj_add_arr(doc, object, "values");
    for (const AttributeValue &value : attribute.values) {
        yyjson_mut_arr_append(values, encode_attribute_value(doc, value));
    }
    return object;
}

static yyjson_mut_val *encode_status(yyjson_mut_doc *doc, const Status &status) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "code", status.code);
    if (!status.sub_codes.empty()) {
        put_texts(doc, object, "sub_codes", status.sub_codes);
    }
    put_optional_text(doc, object, "message", status.message);
    put_optional_elements(doc, object, "detail", status.detail);
    return object;
}

static yyjson_mut_val *encode_subject(yyjson_mut_doc *doc, const Subject &subject) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (subject.name_id.has_value()) {
        yyjson_mut_obj_add_val(doc, object, "name_id",
                               encode_name_id(doc, subject.name_id.value()));
    }
    if (subject.confirmation.has_value()) {
        const SubjectConfirmation &confirmation = subject.confirmation.value();
        yyjson_mut_val *entry = yyjson_mut_obj_add_obj(doc, object, "confirmation");
        put_text(doc, entry, "method", confirmation.method);
        put_optional_text(doc, entry, "recipient", confirmation.recipient);
        put_optional_text(doc, entry, "not_on_or_after", confirmation.not_on_or_after);
        put_optional_text(doc, entry, "not_before", confirmation.not_before);
        put_optional_text(doc, entry, "in_response_to", confirmation.in_response_to);
        put_optional_text(doc, entry, "address", confirmation.address);
    }
    return object;
}

static yyjson_mut_val *encode_conditions(yyjson_mut_doc *doc, const Conditions &conditions) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "not_before", conditions.not_before);
    put_optional_text(doc, object, "not_on_or_after", conditions.not_on_or_after);
    yyjson_mut_val *audiences = yyjson_mut_obj_add_arr(doc, object, "audiences");
    for (const std::vector<std::string> &restriction : conditions.audiences) {
        yyjson_mut_arr_append(audiences, encode_texts(doc, restriction));
    }
    if (conditions.one_time_use) {
        yyjson_mut_obj_add_bool(doc, object, "one_time_use", true);
    }
    if (conditions.proxy_restriction.has_value()) {
        yyjson_mut_val *entry = yyjson_mut_obj_add_obj(doc, object, "proxy_restriction");
        put_optional_number(doc, entry, "count", conditions.proxy_restriction.value().count);
        put_texts(doc, entry, "audiences", conditions.proxy_restriction.value().audiences);
    }
    return object;
}

static yyjson_mut_val *encode_authn_statement(yyjson_mut_doc *doc,
                                              const AuthnStatement &statement) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "authn_instant", statement.authn_instant);
    put_optional_text(doc, object, "session_index", statement.session_index);
    put_optional_text(doc, object, "session_not_on_or_after", statement.session_not_on_or_after);
    if (statement.context.has_value()) {
        const AuthnContext &context = statement.context.value();
        yyjson_mut_val *entry = yyjson_mut_obj_add_obj(doc, object, "context");
        put_optional_text(doc, entry, "class_ref", context.class_ref);
        put_optional_text(doc, entry, "decl_ref", context.decl_ref);
        if (!context.authenticating_authorities.empty()) {
            put_texts(doc, entry, "authenticating_authorities", context.authenticating_authorities);
        }
    }
    if (statement.subject_locality.has_value()) {
        yyjson_mut_val *entry = yyjson_mut_obj_add_obj(doc, object, "subject_locality");
        put_optional_text(doc, entry, "address", statement.subject_locality.value().address);
        put_optional_text(doc, entry, "dns_name", statement.subject_locality.value().dns_name);
    }
    return object;
}

// The function calls itself for an assertion in the advice: the depth of a document has a
// limit.
static yyjson_mut_val *encode_assertion(yyjson_mut_doc *doc, const Assertion &assertion) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "id", assertion.id);
    put_text(doc, object, "issuer", assertion.issuer);
    put_text(doc, object, "issue_instant", assertion.issue_instant);
    put_text(doc, object, "covered_by", std::string(covered_by_text(assertion.covered_by)));
    if (assertion.encrypted) {
        yyjson_mut_obj_add_bool(doc, object, "encrypted", true);
    }
    if (assertion.subject.has_value()) {
        yyjson_mut_obj_add_val(doc, object, "subject",
                               encode_subject(doc, assertion.subject.value()));
    }
    if (assertion.conditions.has_value()) {
        yyjson_mut_obj_add_val(doc, object, "conditions",
                               encode_conditions(doc, assertion.conditions.value()));
    }
    if (assertion.advice.has_value()) {
        const Advice &advice = assertion.advice.value();
        yyjson_mut_val *entry = yyjson_mut_obj_add_obj(doc, object, "advice");
        put_texts(doc, entry, "assertion_id_refs", advice.assertion_id_refs);
        put_texts(doc, entry, "assertion_uri_refs", advice.assertion_uri_refs);
        yyjson_mut_val *assertions = yyjson_mut_obj_add_arr(doc, entry, "assertions");
        for (const Assertion &inner : advice.assertions) {
            yyjson_mut_arr_append(assertions, encode_assertion(doc, inner));
        }
        yyjson_mut_obj_add_val(doc, entry, "elements", encode_elements(doc, advice.elements));
    }
    yyjson_mut_val *authn_statements = yyjson_mut_obj_add_arr(doc, object, "authn_statements");
    for (const AuthnStatement &statement : assertion.authn_statements) {
        yyjson_mut_arr_append(authn_statements, encode_authn_statement(doc, statement));
    }
    yyjson_mut_val *attributes = yyjson_mut_obj_add_arr(doc, object, "attributes");
    for (const Attribute &attribute : assertion.attributes) {
        yyjson_mut_arr_append(attributes, encode_attribute(doc, attribute));
    }
    put_texts(doc, object, "dropped", assertion.dropped);
    yyjson_mut_obj_add_int(doc, object, "not_decrypted", assertion.not_decrypted);
    return object;
}

static yyjson_mut_val *encode_endpoint(yyjson_mut_doc *doc, const Endpoint &endpoint) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "kind", std::string(endpoint_kind_text(endpoint.kind)));
    put_text(doc, object, "binding", std::string(binding_uri(endpoint.binding)));
    put_text(doc, object, "location", endpoint.location);
    put_optional_text(doc, object, "response_location", endpoint.response_location);
    if (endpoint.index.has_value()) {
        yyjson_mut_obj_add_int(doc, object, "index", endpoint.index.value());
    }
    if (endpoint.is_default.has_value()) {
        yyjson_mut_obj_add_bool(doc, object, "is_default", endpoint.is_default.value());
    }
    return object;
}

// The shape `MetadataUse`: the metadata file that the process used.
static yyjson_mut_val *encode_metadata_use(yyjson_mut_doc *doc, const MetadataInfo &metadata) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "path", metadata.path);
    if (!metadata.valid_until.empty()) {
        put_text(doc, object, "valid_until", metadata.valid_until);
    }
    yyjson_mut_obj_add_int(doc, object, "age_seconds", metadata.age_seconds);
    return object;
}

// Adds the members that each verified message has at its end.
static void put_verification(yyjson_mut_doc *doc, yyjson_mut_val *object,
                             const Verification &verification) {
    yyjson_mut_val *signatures = yyjson_mut_obj_add_arr(doc, object, "signatures");
    for (const VerifiedSignature &signature : verification.signatures) {
        yyjson_mut_val *entry = yyjson_mut_arr_add_obj(doc, signatures);
        put_text(doc, entry, "element", signature.element);
        // The signature of a query string is for no element with an ID.
        if (!signature.id.empty()) {
            put_text(doc, entry, "id", signature.id);
        }
        put_text(doc, entry, "algorithm", std::string(signature_method_uri(signature.algorithm)));
        // "" for the signature of a query string, which has no digest algorithm.
        std::optional<std::string> digest;
        if (signature.digest.has_value()) {
            digest = std::string(digest_method_uri(signature.digest.value()));
        }
        put_optional_text(doc, entry, "digest", digest);
        put_text(doc, entry, "certificate_sha256", signature.certificate_sha256);
    }
    yyjson_mut_val *removed = yyjson_mut_obj_add_arr(doc, object, "removed");
    for (const RemovedElement &element : verification.removed) {
        yyjson_mut_val *entry = yyjson_mut_arr_add_obj(doc, removed);
        put_text(doc, entry, "name", element.name);
        if (!element.id.empty()) {
            put_text(doc, entry, "id", element.id);
        }
        put_text(doc, entry, "reason", std::string(signature_reason_text(element.reason)));
    }
    yyjson_mut_obj_add_val(doc, object, "metadata",
                           encode_metadata_use(doc, verification.metadata));
}

// ---- The results of the methods ----

// The shape `ResponseFields`.
static yyjson_mut_val *encode_response_fields(yyjson_mut_doc *doc, const ResponseFields &fields) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "id", fields.id);
    put_optional_text(doc, object, "issuer", fields.issuer);
    put_optional_text(doc, object, "issue_instant", fields.issue_instant);
    put_optional_text(doc, object, "destination", fields.destination);
    put_optional_text(doc, object, "in_response_to", fields.in_response_to);
    if (fields.status.has_value()) {
        yyjson_mut_obj_add_val(doc, object, "status", encode_status(doc, fields.status.value()));
    }
    put_optional_elements(doc, object, "extensions", fields.extensions);
    return object;
}

// Adds an array of the shape `Assertion` with this key.
static void put_assertions(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *key,
                           const std::vector<Assertion> &assertions) {
    yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, key);
    for (const Assertion &assertion : assertions) {
        yyjson_mut_arr_append(array, encode_assertion(doc, assertion));
    }
}

yyjson_mut_val *encode_verified_response(yyjson_mut_doc *doc, const VerifiedResponse &response) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (response.signed_response.has_value()) {
        yyjson_mut_obj_add_val(doc, object, "signed_response",
                               encode_response_fields(doc, response.signed_response.value()));
    }
    put_assertions(doc, object, "assertions", response.assertions);
    yyjson_mut_obj_add_int(doc, object, "not_decrypted", response.not_decrypted);
    put_verification(doc, object, response.verification);
    return object;
}

// The common fields of an AuthnRequest: those that a caller can use in both a signed and
// an unsigned request. It has no identity field.
static yyjson_mut_val *encode_authn_request_facts(yyjson_mut_doc *doc,
                                                  const AuthnRequestFacts &request) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "issuer", request.issuer);
    put_optional_text(doc, object, "id", request.id);
    put_optional_text(doc, object, "issue_instant", request.issue_instant);
    put_optional_text(doc, object, "destination", request.destination);
    put_optional_elements(doc, object, "extensions", request.extensions);
    put_optional_text(doc, object, "relay_state", request.relay_state);
    put_optional_bool(doc, object, "force_authn", request.force_authn);
    put_optional_bool(doc, object, "is_passive", request.is_passive);
    put_optional_text(doc, object, "provider_name", request.provider_name);
    put_optional_number(doc, object, "assertion_consumer_service_index",
                        request.assertion_consumer_service_index);
    put_optional_number(doc, object, "attribute_consuming_service_index",
                        request.attribute_consuming_service_index);
    if (request.name_id_policy.has_value()) {
        const NameIdPolicy &policy = request.name_id_policy.value();
        yyjson_mut_val *entry = yyjson_mut_obj_add_obj(doc, object, "name_id_policy");
        put_optional_text(doc, entry, "format", policy.format);
        put_optional_text(doc, entry, "sp_name_qualifier", policy.sp_name_qualifier);
        put_optional_bool(doc, entry, "allow_create", policy.allow_create);
    }
    if (request.requested_authn_context.has_value()) {
        const RequestedAuthnContext &context = request.requested_authn_context.value();
        yyjson_mut_val *entry = yyjson_mut_obj_add_obj(doc, object, "requested_authn_context");
        // SAML: a requested context with no Comparison is "exact".
        put_text(doc, entry, "comparison",
                 std::string(comparison_text(context.comparison.value_or(Comparison::EXACT))));
        put_texts(doc, entry, "class_refs", context.class_refs);
        put_texts(doc, entry, "decl_refs", context.decl_refs);
    }
    if (request.scoping.has_value()) {
        const Scoping &scoping = request.scoping.value();
        yyjson_mut_val *entry = yyjson_mut_obj_add_obj(doc, object, "scoping");
        put_optional_number(doc, entry, "proxy_count", scoping.proxy_count);
        yyjson_mut_val *providers = yyjson_mut_obj_add_arr(doc, entry, "idp_list");
        for (const IdpEntry &provider : scoping.idp_list) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, providers);
            put_text(doc, item, "provider_id", provider.provider_id);
            put_optional_text(doc, item, "name", provider.name);
            put_optional_text(doc, item, "loc", provider.loc);
        }
        put_texts(doc, entry, "requester_ids", scoping.requester_ids);
    }
    put_optional_text(doc, object, "protocol_binding", request.protocol_binding);
    put_optional_text(doc, object, "assertion_consumer_service_url",
                      request.assertion_consumer_service_url);
    return object;
}

static yyjson_mut_val *encode_signed_authn_request(yyjson_mut_doc *doc,
                                                   const SignedAuthnRequest &request) {
    yyjson_mut_val *object = encode_authn_request_facts(doc, request.facts);
    if (request.subject_name_id.has_value()) {
        yyjson_mut_obj_add_val(doc, object, "subject_name_id",
                               encode_name_id(doc, request.subject_name_id.value()));
    }
    return object;
}

static yyjson_mut_val *encode_unsigned_authn_request(yyjson_mut_doc *doc,
                                                     const UnsignedAuthnRequest &request) {
    return encode_authn_request_facts(doc, request.facts);
}

yyjson_mut_val *encode_decoded_authn_request(yyjson_mut_doc *doc,
                                             const DecodedAuthnRequest &request) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (const SignedAuthnRequest *signed_request =
            std::get_if<SignedAuthnRequest>(&request.request)) {
        yyjson_mut_obj_add_val(doc, object, "signed_request",
                               encode_signed_authn_request(doc, *signed_request));
    } else if (const UnsignedAuthnRequest *unsigned_request =
                   std::get_if<UnsignedAuthnRequest>(&request.request)) {
        yyjson_mut_obj_add_val(doc, object, "unsigned_request",
                               encode_unsigned_authn_request(doc, *unsigned_request));
    }
    yyjson_mut_obj_add_val(doc, object, "response_endpoint",
                           encode_endpoint(doc, request.response_endpoint));
    put_verification(doc, object, request.verification);
    return object;
}

// The fields that a LogoutRequest and a LogoutResponse both have, in `object`.
static void put_logout_fields(yyjson_mut_doc *doc, yyjson_mut_val *object,
                              const LogoutFields &fields) {
    put_optional_text(doc, object, "id", fields.id);
    put_optional_text(doc, object, "issue_instant", fields.issue_instant);
    put_text(doc, object, "issuer", fields.issuer);
    put_optional_text(doc, object, "destination", fields.destination);
    put_optional_elements(doc, object, "extensions", fields.extensions);
    put_optional_text(doc, object, "relay_state", fields.relay_state);
}

yyjson_mut_val *encode_verified_logout_request(yyjson_mut_doc *doc,
                                               const VerifiedLogoutRequest &logout) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_logout_fields(doc, object, logout.fields);
    const LogoutRequestDetails &request = logout.request;
    yyjson_mut_obj_add_val(doc, object, "name_id", encode_name_id(doc, request.name_id));
    put_texts(doc, object, "session_indexes", request.session_indexes);
    put_optional_text(doc, object, "reason", request.reason);
    put_optional_text(doc, object, "not_on_or_after", request.not_on_or_after);
    put_verification(doc, object, logout.verification);
    return object;
}

yyjson_mut_val *encode_verified_logout_response(yyjson_mut_doc *doc,
                                                const VerifiedLogoutResponse &logout) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_logout_fields(doc, object, logout.fields);
    put_optional_text(doc, object, "in_response_to", logout.in_response_to);
    yyjson_mut_obj_add_val(doc, object, "status", encode_status(doc, logout.status));
    put_verification(doc, object, logout.verification);
    return object;
}

yyjson_mut_val *encode_encoded_message(yyjson_mut_doc *doc, const EncodedMessage &message) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "id", message.id);
    put_text(doc, object, "issue_instant", message.issue_instant);
    put_text(doc, object, "binding", std::string(binding_text(message.binding)));
    put_text(doc, object, "destination", message.destination);
    put_text(doc, object, "form_field", message.form_field);
    put_optional_text(doc, object, "encoded", message.encoded);
    put_optional_text(doc, object, "query", message.query);
    if (message.assertion_ids.has_value()) {
        put_texts(doc, object, "assertion_ids", message.assertion_ids.value());
    }
    if (message.encrypted.has_value()) {
        yyjson_mut_obj_add_bool(doc, object, "encrypted", message.encrypted.value());
    }
    return object;
}

yyjson_mut_val *encode_self_metadata(yyjson_mut_doc *doc, const SelfMetadata &metadata) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "xml", metadata.xml);
    put_text(doc, object, "valid_until", metadata.valid_until);
    put_text(doc, object, "sha256", metadata.sha256);
    return object;
}

static yyjson_mut_val *encode_certificate(yyjson_mut_doc *doc, const CertificateInfo &certificate) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "sha256", certificate.sha256);
    put_text(doc, object, "certificate", certificate.certificate);
    put_text(doc, object, "not_after", certificate.not_after);
    yyjson_mut_obj_add_bool(doc, object, "has_key", certificate.has_key);
    return object;
}

yyjson_mut_val *encode_process_info(yyjson_mut_doc *doc, const ProcessInfo &info) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "name", info.name);
    put_text(doc, object, "version", info.version);
    put_text(doc, object, "interface", info.interface);

    // One member for each library: its name, with its version as the value.
    yyjson_mut_val *libraries = yyjson_mut_obj_add_obj(doc, object, "libraries");
    for (const LibraryInfo &library : info.libraries) {
        yyjson_mut_obj_add(libraries, yyjson_mut_strcpy(doc, library.name.c_str()),
                           yyjson_mut_strcpy(doc, library.version.c_str()));
    }

    yyjson_mut_val *limits = yyjson_mut_obj_add_obj(doc, object, "limits");
    yyjson_mut_obj_add_int(doc, limits, "request_ms", info.limit_request_ms);
    yyjson_mut_obj_add_uint(doc, limits, "request_bytes", info.limit_request_bytes);
    yyjson_mut_obj_add_uint(doc, limits, "response_bytes", info.limit_response_bytes);
    yyjson_mut_obj_add_uint(doc, limits, "message_bytes", info.limit_message_bytes);
    yyjson_mut_obj_add_int(doc, limits, "elements", info.limit_elements);
    yyjson_mut_obj_add_int(doc, limits, "attributes", info.limit_attributes);
    yyjson_mut_obj_add_int(doc, limits, "namespaces", info.limit_namespaces);
    yyjson_mut_obj_add_int(doc, limits, "namespace_uri_bytes", info.limit_namespace_uri_bytes);
    yyjson_mut_obj_add_int(doc, limits, "namespace_prefix_bytes",
                           info.limit_namespace_prefix_bytes);
    yyjson_mut_obj_add_int(doc, limits, "inclusive_prefixes", info.limit_inclusive_prefixes);
    yyjson_mut_obj_add_int(doc, limits, "signatures", info.limit_signatures);
    yyjson_mut_obj_add_int(doc, limits, "nested_levels", info.limit_nested_levels);
    yyjson_mut_obj_add_int(doc, limits, "encrypted_in_child", info.limit_encrypted_in_child);
    yyjson_mut_obj_add_int(doc, limits, "certificates", info.limit_certificates);

    yyjson_mut_val *entity = yyjson_mut_obj_add_obj(doc, object, "entity");
    put_text(doc, entity, "entity_id", info.entity_id);
    put_text(doc, entity, "role", std::string(role_text(info.role)));
    put_text(doc, entity, "descriptor_sha256", info.descriptor_sha256);
    yyjson_mut_val *signing = yyjson_mut_obj_add_arr(doc, entity, "signing");
    for (const CertificateInfo &certificate : info.signing) {
        yyjson_mut_arr_append(signing, encode_certificate(doc, certificate));
    }
    yyjson_mut_val *decryption = yyjson_mut_obj_add_arr(doc, entity, "decryption");
    for (const CertificateInfo &certificate : info.decryption) {
        yyjson_mut_arr_append(decryption, encode_certificate(doc, certificate));
    }
    yyjson_mut_obj_add_uint(doc, entity, "retired_keys", info.retired_keys);
    yyjson_mut_val *endpoints = yyjson_mut_obj_add_arr(doc, entity, "endpoints");
    for (const Endpoint &endpoint : info.endpoints) {
        yyjson_mut_arr_append(endpoints, encode_endpoint(doc, endpoint));
    }

    put_text(doc, object, "metadata_dir", info.metadata_dir);
    yyjson_mut_obj_add_int(doc, object, "metadata_max_age_seconds", info.metadata_max_age_seconds);
    put_text(doc, object, "metadata_trust", info.metadata_trust);
    yyjson_mut_obj_add_uint(doc, object, "metadata_trust_certificates",
                            info.metadata_trust_certificates);

    yyjson_mut_val *policy = yyjson_mut_obj_add_obj(doc, object, "policy");
    yyjson_mut_val *verification = yyjson_mut_obj_add_obj(doc, policy, "verification");
    put_text(doc, verification, "signature", info.verification_signature_policy);
    yyjson_mut_val *response = yyjson_mut_obj_add_obj(doc, policy, "response");
    put_text(doc, response, "signing", info.response_signing);
    put_text(doc, response, "encryption", info.response_encryption);
    put_text(doc, response, "encryption_algorithm", info.response_encryption_algorithm);
    yyjson_mut_val *decryption_policy = yyjson_mut_obj_add_obj(doc, policy, "decryption");
    yyjson_mut_obj_add_bool(doc, decryption_policy, "signed_only", info.decryption_signed_only);
    yyjson_mut_val *checks_policy = yyjson_mut_obj_add_obj(doc, policy, "checks");
    yyjson_mut_obj_add_bool(doc, checks_policy, "allow_unsolicited", info.allow_unsolicited);
    yyjson_mut_obj_add_bool(doc, checks_policy, "enforce_audience", info.enforce_audience);
    yyjson_mut_obj_add_bool(doc, checks_policy, "enforce_destination_when_signed",
                            info.enforce_destination_when_signed);
    yyjson_mut_obj_add_bool(doc, checks_policy, "enforce_authn_statement",
                            info.enforce_authn_statement);
    yyjson_mut_obj_add_int(doc, checks_policy, "clock_skew_seconds", info.clock_skew_seconds);
    yyjson_mut_obj_add_int(doc, checks_policy, "max_message_age_seconds",
                           info.max_message_age_seconds);

    yyjson_mut_val *profile = yyjson_mut_obj_add_obj(doc, object, "profile");
    put_text(doc, profile, "default", info.profile.default_name);
    yyjson_mut_val *peers = yyjson_mut_obj_add_obj(doc, profile, "peers");
    for (const ProfilePeerInfo &peer : info.profile.peers) {
        // The key is not copied by yyjson_mut_obj_add_*: copy it into the document.
        yyjson_mut_obj_add(peers, yyjson_mut_strcpy(doc, peer.entity_id.c_str()),
                           yyjson_mut_strcpy(doc, peer.name.c_str()));
    }
    yyjson_mut_val *rules = yyjson_mut_obj_add_obj(doc, profile, "rules");
    for (const ProfileRulesInfo &entry : info.profile.rules) {
        yyjson_mut_val *ids = yyjson_mut_arr(doc);
        if (ids == nullptr ||
            !yyjson_mut_obj_add(rules, yyjson_mut_strcpy(doc, entry.name.c_str()), ids)) {
            continue;
        }
        for (const std::string &rule_id : entry.rule_ids) {
            yyjson_mut_arr_add_strcpy(doc, ids, rule_id.c_str());
        }
    }

    put_texts(doc, object, "methods", info.methods);
    return object;
}

// ---- metadata.describe ----

// A list of the shape `LocalizedText`.
static yyjson_mut_val *encode_localized_texts(yyjson_mut_doc *doc,
                                              const std::vector<DescribedText> &texts) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const DescribedText &text : texts) {
        yyjson_mut_val *entry = yyjson_mut_arr_add_obj(doc, array);
        put_text(doc, entry, "lang", text.lang);
        put_text(doc, entry, "text", text.text);
    }
    return array;
}

static yyjson_mut_val *
encode_attribute_consuming_service(yyjson_mut_doc *doc,
                                   const DescribedAttributeConsumingService &service) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_int(doc, object, "index", service.index);
    yyjson_mut_obj_add_bool(doc, object, "is_default", service.is_default);
    yyjson_mut_obj_add_val(doc, object, "names", encode_localized_texts(doc, service.names));
    yyjson_mut_val *attributes = yyjson_mut_obj_add_arr(doc, object, "requested_attributes");
    for (const DescribedRequestedAttribute &attribute : service.requested_attributes) {
        yyjson_mut_val *entry = yyjson_mut_arr_add_obj(doc, attributes);
        put_text(doc, entry, "name", attribute.name);
        put_optional_text(doc, entry, "name_format", attribute.name_format);
        put_optional_text(doc, entry, "friendly_name", attribute.friendly_name);
        yyjson_mut_obj_add_bool(doc, entry, "is_required", attribute.is_required);
    }
    return object;
}

static yyjson_mut_val *encode_contact(yyjson_mut_doc *doc, const ContactPerson &contact) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "type", contact.type);
    put_optional_text(doc, object, "company", contact.company);
    put_optional_text(doc, object, "given_name", contact.given_name);
    put_optional_text(doc, object, "sur_name", contact.sur_name);
    put_texts(doc, object, "email_addresses", contact.email_addresses);
    put_texts(doc, object, "telephone_numbers", contact.telephone_numbers);
    return object;
}

yyjson_mut_val *encode_metadata_description(yyjson_mut_doc *doc,
                                            const MetadataDescription &description) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "entity_id", description.entity_id);
    put_text(doc, object, "role", std::string(role_text(description.role)));
    yyjson_mut_obj_add_val(doc, object, "metadata", encode_metadata_use(doc, description.metadata));
    yyjson_mut_val *endpoints = yyjson_mut_obj_add_arr(doc, object, "endpoints");
    for (const Endpoint &endpoint : description.endpoints) {
        yyjson_mut_arr_append(endpoints, encode_endpoint(doc, endpoint));
    }
    put_texts(doc, object, "name_id_formats", description.name_id_formats);
    put_optional_bool(doc, object, "authn_requests_signed", description.authn_requests_signed);
    put_optional_bool(doc, object, "want_assertions_signed", description.want_assertions_signed);
    put_optional_bool(doc, object, "want_authn_requests_signed",
                      description.want_authn_requests_signed);
    yyjson_mut_val *services = yyjson_mut_obj_add_arr(doc, object, "attribute_consuming_services");
    for (const DescribedAttributeConsumingService &service :
         description.attribute_consuming_services) {
        yyjson_mut_arr_append(services, encode_attribute_consuming_service(doc, service));
    }
    if (description.organization.has_value()) {
        const DescribedOrganization &organization = description.organization.value();
        yyjson_mut_val *entry = yyjson_mut_obj_add_obj(doc, object, "organization");
        yyjson_mut_obj_add_val(doc, entry, "names",
                               encode_localized_texts(doc, organization.names));
        yyjson_mut_obj_add_val(doc, entry, "display_names",
                               encode_localized_texts(doc, organization.display_names));
        yyjson_mut_obj_add_val(doc, entry, "urls", encode_localized_texts(doc, organization.urls));
    }
    yyjson_mut_val *contacts = yyjson_mut_obj_add_arr(doc, object, "contacts");
    for (const ContactPerson &contact : description.contacts) {
        yyjson_mut_arr_append(contacts, encode_contact(doc, contact));
    }
    yyjson_mut_obj_add_val(doc, object, "entity_extensions",
                           encode_elements(doc, description.entity_extensions));
    yyjson_mut_obj_add_val(doc, object, "role_extensions",
                           encode_elements(doc, description.role_extensions));
    return object;
}

} // namespace json
