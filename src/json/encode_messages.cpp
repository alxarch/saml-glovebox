// The results of the methods for incoming messages: response.verify,
// authn_request.decode, logout_request.verify and logout_response.verify (encode.hpp).
#include <string>
#include <variant>
#include <vector>

#include "encode.hpp"
#include "results.hpp"

namespace json {

// ---- response.verify ----

// The shape `ResponseFields`.
static yyjson_mut_val *response_fields_value(yyjson_mut_doc *doc, const ResponseFields &fields) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "id", fields.id);
    put_optional_text(doc, object, "issuer", fields.issuer);
    put_optional_text(doc, object, "issue_instant", fields.issue_instant);
    put_optional_text(doc, object, "destination", fields.destination);
    put_optional_text(doc, object, "in_response_to", fields.in_response_to);
    if (fields.status.has_value()) {
        put_value(doc, object, "status", status_value(doc, fields.status.value()));
    }
    put_optional_elements(doc, object, "extensions", fields.extensions);
    return object;
}

std::string encode_verified_response(const std::string &id, const VerifiedResponse &response) {
    const MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *result = yyjson_mut_obj(doc);
    if (response.signed_response.has_value()) {
        put_value(doc, result, "signed_response",
                  response_fields_value(doc, response.signed_response.value()));
    }
    put_value(doc, result, "assertions", assertions_value(doc, response.assertions));
    // Always written: an empty list when no assertion was accepted.
    yyjson_mut_val *replay = yyjson_mut_arr(doc);
    for (const ReplayEntry &entry : response.replay) {
        yyjson_mut_val *object = yyjson_mut_obj(doc);
        put_text(doc, object, "replay_key", entry.replay_key);
        put_integer(doc, object, "expires_at_ms", entry.expires_at_ms);
        yyjson_mut_arr_append(replay, object);
    }
    put_value(doc, result, "replay", replay);
    yyjson_mut_val *replay_contract = yyjson_mut_obj(doc);
    put_replay_contract(doc, replay_contract, response.replay_contract);
    put_value(doc, result, "replay_contract", replay_contract);
    put_integer(doc, result, "not_decrypted", response.not_decrypted);
    put_verification(doc, result, response.verification);
    return result_response(doc, id, result);
}

// ---- authn_request.decode ----

static yyjson_mut_val *name_id_policy_value(yyjson_mut_doc *doc, const NameIdPolicy &policy) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_text(doc, object, "format", policy.format);
    put_optional_text(doc, object, "sp_name_qualifier", policy.sp_name_qualifier);
    put_optional_bool(doc, object, "allow_create", policy.allow_create);
    return object;
}

static yyjson_mut_val *requested_authn_context_value(yyjson_mut_doc *doc,
                                                     const RequestedAuthnContext &context) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    // SAML: a requested context with no Comparison is "exact".
    put_text(doc, object, "comparison",
             comparison_text(context.comparison.value_or(Comparison::EXACT)));
    put_texts(doc, object, "class_refs", context.class_refs);
    put_texts(doc, object, "decl_refs", context.decl_refs);
    return object;
}

static yyjson_mut_val *scoping_value(yyjson_mut_doc *doc, const Scoping &scoping) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_optional_integer(doc, object, "proxy_count", scoping.proxy_count);
    yyjson_mut_val *idp_list = yyjson_mut_arr(doc);
    for (const IdpEntry &provider : scoping.idp_list) {
        yyjson_mut_val *entry = yyjson_mut_obj(doc);
        put_text(doc, entry, "provider_id", provider.provider_id);
        put_optional_text(doc, entry, "name", provider.name);
        put_optional_text(doc, entry, "loc", provider.loc);
        yyjson_mut_arr_append(idp_list, entry);
    }
    put_value(doc, object, "idp_list", idp_list);
    put_texts(doc, object, "requester_ids", scoping.requester_ids);
    return object;
}

// The common fields of an AuthnRequest: those that a caller can use in both a signed and
// an unsigned request. It has no identity field.
static yyjson_mut_val *authn_request_facts_value(yyjson_mut_doc *doc,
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
    put_optional_integer(doc, object, "assertion_consumer_service_index",
                         request.assertion_consumer_service_index);
    put_optional_integer(doc, object, "attribute_consuming_service_index",
                         request.attribute_consuming_service_index);
    if (request.name_id_policy.has_value()) {
        put_value(doc, object, "name_id_policy",
                  name_id_policy_value(doc, request.name_id_policy.value()));
    }
    if (request.requested_authn_context.has_value()) {
        put_value(doc, object, "requested_authn_context",
                  requested_authn_context_value(doc, request.requested_authn_context.value()));
    }
    if (request.scoping.has_value()) {
        put_value(doc, object, "scoping", scoping_value(doc, request.scoping.value()));
    }
    put_optional_text(doc, object, "protocol_binding", request.protocol_binding);
    put_optional_text(doc, object, "assertion_consumer_service_url",
                      request.assertion_consumer_service_url);
    return object;
}

// The signed request of `request`, or nullptr for an unsigned request.
static const SignedAuthnRequest *signed_request_of(const DecodedAuthnRequest &request) {
    return std::get_if<SignedAuthnRequest>(&request.request);
}

// The result has exactly one of `signed_request` and `unsigned_request`. Only the signed
// request has `subject_name_id`, after the common fields.
std::string encode_decoded_authn_request(const std::string &id,
                                         const DecodedAuthnRequest &request) {
    const MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *result = yyjson_mut_obj(doc);
    const SignedAuthnRequest *signed_request = signed_request_of(request);
    if (signed_request != nullptr) {
        yyjson_mut_val *object = authn_request_facts_value(doc, signed_request->facts);
        if (signed_request->subject_name_id.has_value()) {
            put_value(doc, object, "subject_name_id",
                      name_id_value(doc, signed_request->subject_name_id.value()));
        }
        put_value(doc, result, "signed_request", object);
    } else {
        const UnsignedAuthnRequest &unsigned_request =
            std::get<UnsignedAuthnRequest>(request.request);
        put_value(doc, result, "unsigned_request",
                  authn_request_facts_value(doc, unsigned_request.facts));
    }
    put_value(doc, result, "response_endpoint", endpoint_value(doc, request.response_endpoint));
    put_verification(doc, result, request.verification);
    return result_response(doc, id, result);
}

// ---- The logout verify methods ----

// Adds the fields that a LogoutRequest and a LogoutResponse both have.
static void put_logout_fields(yyjson_mut_doc *doc, yyjson_mut_val *object,
                              const LogoutFields &fields) {
    put_optional_text(doc, object, "id", fields.id);
    put_optional_text(doc, object, "issue_instant", fields.issue_instant);
    put_text(doc, object, "issuer", fields.issuer);
    put_optional_text(doc, object, "destination", fields.destination);
    put_optional_elements(doc, object, "extensions", fields.extensions);
    put_optional_text(doc, object, "relay_state", fields.relay_state);
}

std::string encode_verified_logout_request(const std::string &id,
                                           const VerifiedLogoutRequest &logout) {
    const MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *result = yyjson_mut_obj(doc);
    put_logout_fields(doc, result, logout.fields);
    put_value(doc, result, "name_id", name_id_value(doc, logout.request.name_id));
    put_texts(doc, result, "session_indexes", logout.request.session_indexes);
    put_optional_text(doc, result, "reason", logout.request.reason);
    put_optional_text(doc, result, "not_on_or_after", logout.request.not_on_or_after);
    put_verification(doc, result, logout.verification);
    return result_response(doc, id, result);
}

std::string encode_verified_logout_response(const std::string &id,
                                            const VerifiedLogoutResponse &logout) {
    const MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *result = yyjson_mut_obj(doc);
    put_logout_fields(doc, result, logout.fields);
    put_optional_text(doc, result, "in_response_to", logout.in_response_to);
    put_value(doc, result, "status", status_value(doc, logout.status));
    put_verification(doc, result, logout.verification);
    return result_response(doc, id, result);
}

} // namespace json
