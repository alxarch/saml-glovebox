// The results of the methods for incoming messages: response.verify,
// authn_request.decode, logout_request.verify and logout_response.verify (encode.hpp).
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "encode.hpp"
#include "results_reflect.hpp"

namespace json {

// ---- response.verify ----

// The shape `ResponseFields`.
struct ResponseFieldsOut {
    std::optional<std::string> id;
    std::optional<std::string> issuer;
    std::optional<std::string> issue_instant;
    std::optional<std::string> destination;
    std::optional<std::string> in_response_to;
    std::optional<StatusOut> status;
    std::optional<std::vector<CallerElement>> extensions;
};

struct ReplayEntryOut {
    std::string replay_key;
    int64_t expires_at_ms = 0;
};

struct VerifiedResponseOut {
    std::optional<ResponseFieldsOut> signed_response;
    std::vector<Assertion> assertions;
    // Always written: an empty list when no assertion was accepted.
    std::vector<ReplayEntryOut> replay;
    ReplayContractOut replay_contract;
    int64_t not_decrypted = 0;
    rfl::Flatten<VerificationOut> verification;
};

std::string encode_verified_response(const std::string &id, const VerifiedResponse &response) {
    VerifiedResponseOut result = {
        .assertions = response.assertions,
        .replay_contract = to_result(response.replay_contract),
        .not_decrypted = response.not_decrypted,
        .verification = to_result(response.verification),
    };
    for (const ReplayEntry &entry : response.replay) {
        result.replay.push_back(ReplayEntryOut{
            .replay_key = entry.replay_key,
            .expires_at_ms = entry.expires_at_ms,
        });
    }
    if (response.signed_response.has_value()) {
        const ResponseFields &fields = response.signed_response.value();
        result.signed_response = ResponseFieldsOut{
            .id = fields.id,
            .issuer = fields.issuer,
            .issue_instant = fields.issue_instant,
            .destination = fields.destination,
            .in_response_to = fields.in_response_to,
            .status = to_result<StatusOut>(fields.status),
            .extensions = fields.extensions,
        };
    }
    return write_result_response(id, result);
}

// ---- authn_request.decode ----

struct NameIdPolicyOut {
    std::optional<std::string> format;
    std::optional<std::string> sp_name_qualifier;
    std::optional<bool> allow_create;
};

struct RequestedAuthnContextOut {
    std::string comparison;
    std::vector<std::string> class_refs;
    std::vector<std::string> decl_refs;
};

struct IdpEntryOut {
    std::string provider_id;
    std::optional<std::string> name;
    std::optional<std::string> loc;
};

struct ScopingOut {
    std::optional<int64_t> proxy_count;
    std::vector<IdpEntryOut> idp_list;
    std::vector<std::string> requester_ids;
};

// The common fields of an AuthnRequest: those that a caller can use in both a signed and
// an unsigned request. It has no identity field.
struct AuthnRequestFactsOut {
    std::string issuer;
    std::optional<std::string> id;
    std::optional<std::string> issue_instant;
    std::optional<std::string> destination;
    std::optional<std::vector<CallerElement>> extensions;
    std::optional<std::string> relay_state;
    std::optional<bool> force_authn;
    std::optional<bool> is_passive;
    std::optional<std::string> provider_name;
    std::optional<int64_t> assertion_consumer_service_index;
    std::optional<int64_t> attribute_consuming_service_index;
    std::optional<NameIdPolicyOut> name_id_policy;
    std::optional<RequestedAuthnContextOut> requested_authn_context;
    std::optional<ScopingOut> scoping;
    std::optional<std::string> protocol_binding;
    std::optional<std::string> assertion_consumer_service_url;
};

struct SignedAuthnRequestOut {
    rfl::Flatten<AuthnRequestFactsOut> facts;
    std::optional<NameIdOut> subject_name_id;
};

struct DecodedAuthnRequestOut {
    std::optional<SignedAuthnRequestOut> signed_request;
    std::optional<AuthnRequestFactsOut> unsigned_request;
    EndpointOut response_endpoint;
    rfl::Flatten<VerificationOut> verification;
};

static AuthnRequestFactsOut to_result(const AuthnRequestFacts &request) {
    AuthnRequestFactsOut result = {
        .issuer = request.issuer,
        .id = request.id,
        .issue_instant = request.issue_instant,
        .destination = request.destination,
        .extensions = request.extensions,
        .relay_state = request.relay_state,
        .force_authn = request.force_authn,
        .is_passive = request.is_passive,
        .provider_name = request.provider_name,
        .assertion_consumer_service_index = request.assertion_consumer_service_index,
        .attribute_consuming_service_index = request.attribute_consuming_service_index,
        .protocol_binding = request.protocol_binding,
        .assertion_consumer_service_url = request.assertion_consumer_service_url,
    };
    if (request.name_id_policy.has_value()) {
        const NameIdPolicy &policy = request.name_id_policy.value();
        result.name_id_policy = NameIdPolicyOut{
            .format = policy.format,
            .sp_name_qualifier = policy.sp_name_qualifier,
            .allow_create = policy.allow_create,
        };
    }
    if (request.requested_authn_context.has_value()) {
        const RequestedAuthnContext &context = request.requested_authn_context.value();
        // SAML: a requested context with no Comparison is "exact".
        result.requested_authn_context = RequestedAuthnContextOut{
            .comparison =
                std::string(comparison_text(context.comparison.value_or(Comparison::EXACT))),
            .class_refs = context.class_refs,
            .decl_refs = context.decl_refs,
        };
    }
    if (request.scoping.has_value()) {
        const Scoping &scoping = request.scoping.value();
        ScopingOut value = {
            .proxy_count = scoping.proxy_count,
            .requester_ids = scoping.requester_ids,
        };
        for (const IdpEntry &provider : scoping.idp_list) {
            value.idp_list.push_back(IdpEntryOut{
                .provider_id = provider.provider_id,
                .name = provider.name,
                .loc = provider.loc,
            });
        }
        result.scoping = value;
    }
    return result;
}

std::string encode_decoded_authn_request(const std::string &id,
                                         const DecodedAuthnRequest &request) {
    DecodedAuthnRequestOut result = {
        .response_endpoint = to_result(request.response_endpoint),
        .verification = to_result(request.verification),
    };
    if (const SignedAuthnRequest *signed_request =
            std::get_if<SignedAuthnRequest>(&request.request)) {
        result.signed_request = SignedAuthnRequestOut{
            .facts = to_result(signed_request->facts),
            .subject_name_id = to_result<NameIdOut>(signed_request->subject_name_id),
        };
    } else if (const UnsignedAuthnRequest *unsigned_request =
                   std::get_if<UnsignedAuthnRequest>(&request.request)) {
        result.unsigned_request = to_result(unsigned_request->facts);
    }
    return write_result_response(id, result);
}

// ---- The logout verify methods ----

// The fields that a LogoutRequest and a LogoutResponse both have.
struct LogoutFieldsOut {
    std::optional<std::string> id;
    std::optional<std::string> issue_instant;
    std::string issuer;
    std::optional<std::string> destination;
    std::optional<std::vector<CallerElement>> extensions;
    std::optional<std::string> relay_state;
};

struct VerifiedLogoutRequestOut {
    rfl::Flatten<LogoutFieldsOut> fields;
    NameIdOut name_id;
    std::vector<std::string> session_indexes;
    std::optional<std::string> reason;
    std::optional<std::string> not_on_or_after;
    rfl::Flatten<VerificationOut> verification;
};

struct VerifiedLogoutResponseOut {
    rfl::Flatten<LogoutFieldsOut> fields;
    std::optional<std::string> in_response_to;
    StatusOut status;
    rfl::Flatten<VerificationOut> verification;
};

static LogoutFieldsOut to_result(const LogoutFields &fields) {
    return LogoutFieldsOut{
        .id = fields.id,
        .issue_instant = fields.issue_instant,
        .issuer = fields.issuer,
        .destination = fields.destination,
        .extensions = fields.extensions,
        .relay_state = fields.relay_state,
    };
}

std::string encode_verified_logout_request(const std::string &id,
                                           const VerifiedLogoutRequest &logout) {
    const VerifiedLogoutRequestOut result = {
        .fields = to_result(logout.fields),
        .name_id = to_result(logout.request.name_id),
        .session_indexes = logout.request.session_indexes,
        .reason = logout.request.reason,
        .not_on_or_after = logout.request.not_on_or_after,
        .verification = to_result(logout.verification),
    };
    return write_result_response(id, result);
}

std::string encode_verified_logout_response(const std::string &id,
                                            const VerifiedLogoutResponse &logout) {
    const VerifiedLogoutResponseOut result = {
        .fields = to_result(logout.fields),
        .in_response_to = logout.in_response_to,
        .status = to_result(logout.status),
        .verification = to_result(logout.verification),
    };
    return write_result_response(id, result);
}

} // namespace json
