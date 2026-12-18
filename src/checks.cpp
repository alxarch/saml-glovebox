#include <cstdint>
#include <string>
#include <variant>

#include "checks.hpp"

#include "algorithms.hpp"
#include "limits.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
#include "times.hpp"
#include "xml/xml.hpp"

// True if `location` is the location of an endpoint of the local entity of the kind `kind`.
static bool is_local_endpoint(std::string_view location, EndpointKind kind,
                              const CheckPolicy &policy) {
    for (const Endpoint &endpoint : policy.local_entity.endpoints) {
        if (endpoint.kind == kind && endpoint.location == location) {
            return true;
        }
    }
    return false;
}

// The ID, the version and the issue time of the root or of an assertion.
static void check_identity(xml::Node element, int64_t now, int64_t skew) {
    std::string_view id = element.attr("ID").value_or("");
    if (id.empty() || id.size() > MAX_SIGNED_ID_BYTES) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::ID,
            .message = "an element has no correct ID",
            .data = ConditionErrorData{.check = ConditionCheck::ID},
        };
    }
    if (element.attr("Version").value_or("") != "2.0") {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::VERSION,
            .message = "an element is not SAML 2.0",
            .data = ConditionErrorData{.check = ConditionCheck::VERSION},
        };
    }
    std::optional<int64_t> issued =
        element.attr("IssueInstant").transform(trim).transform(expect_unix_seconds);
    if (!issued.has_value()) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::TIME,
            .message = "an element has no IssueInstant",
            .data = ConditionErrorData{.check = ConditionCheck::TIME},
        };
    }
    if (issued.value() > now + skew) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::TIME,
            .message = "an element has an IssueInstant in the future",
            .data = ConditionErrorData{.check = ConditionCheck::TIME},
        };
    }
}

// The IssueInstant of the root of an incoming message is not older than the maximum age
// plus the clock skew. A signed message can be in a URL, a log or the history of a browser;
// without this check it could be sent again at each later time.
static void check_message_age(xml::Node root, const CheckPolicy &policy) {
    std::optional<int64_t> issued =
        root.attr("IssueInstant").transform(trim).transform(expect_unix_seconds);
    int64_t oldest = policy.now - policy.max_message_age_seconds - policy.clock_skew_seconds;
    if (issued.has_value() && issued.value() < oldest) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::TIME,
            .message = "the message is older than the maximum age",
            .data = ConditionErrorData{.check = ConditionCheck::TIME},
        };
    }
}

// The InResponseTo of an element must be the ID of the request of the caller. With no
// request, it must be absent.
static void check_in_response_to(xml::Node element, const std::string &request_id) {
    std::optional<std::string_view> value = element.attr("InResponseTo");
    if (request_id.empty()) {
        if (value.has_value()) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::IN_RESPONSE_TO,
                .message = "the message answers a request that the caller did not give",
                .data = ConditionErrorData{.check = ConditionCheck::IN_RESPONSE_TO},
            };
        }
        return;
    }
    // An absent value is not equal to a text.
    if (value != request_id) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::IN_RESPONSE_TO,
            .message = "the message does not answer the request of the caller",
            .data = ConditionErrorData{.check = ConditionCheck::IN_RESPONSE_TO},
        };
    }
}

// The saml:Conditions of an assertion: the times and the audience.
static void check_conditions(xml::Node assertion, const CheckPolicy &policy) {
    int64_t restrictions = 0;
    std::optional<xml::Node> found_conditions =
        assertion.expect_at_most_one_child(xml::SAML.Conditions, ErrorDetail::CONDITIONS);
    if (found_conditions.has_value()) {
        xml::Node conditions = found_conditions.value();
        std::optional<int64_t> not_before =
            conditions.attr("NotBefore").transform(trim).transform(expect_unix_seconds);
        if (not_before.has_value() && not_before.value() > policy.now + policy.clock_skew_seconds) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::TIME,
                .message = "the assertion is not yet valid",
                .data = ConditionErrorData{.check = ConditionCheck::TIME},
            };
        }
        std::optional<int64_t> not_on_or_after =
            conditions.attr("NotOnOrAfter").transform(trim).transform(expect_unix_seconds);
        if (not_on_or_after.has_value() &&
            not_on_or_after.value() <= policy.now - policy.clock_skew_seconds) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::TIME,
                .message = "the assertion is not valid at this time",
                .data = ConditionErrorData{.check = ConditionCheck::TIME},
            };
        }

        for (xml::Node condition : conditions.children()) {
            if (condition.name() == xml::SAML.AudienceRestriction) {
                // The local entity must be in each restriction.
                restrictions = restrictions + 1;
                bool found = false;
                for (xml::Node audience : condition.children(xml::SAML.Audience)) {
                    if (trim(audience.expect_text()) == policy.local_entity.entity_id) {
                        found = true;
                    }
                }
                if (!found) {
                    throw Refusal{
                        .reason = ErrorReason::CONDITION,
                        .detail = ConditionCheck::AUDIENCE,
                        .message = "the assertion is not for the local entity",
                        .data = ConditionErrorData{.check = ConditionCheck::AUDIENCE},
                    };
                }
            } else if (condition.name() != xml::SAML.OneTimeUse &&
                       condition.name() != xml::SAML.ProxyRestriction) {
                // SAML: an assertion with a condition that the reader does not know is not
                // valid.
                throw Refusal{
                    .reason = ErrorReason::CONDITION,
                    .detail = ConditionCheck::UNKNOWN_CONDITION,
                    .message = "the assertion has a condition that is not known",
                    .data = ConditionErrorData{.check = ConditionCheck::UNKNOWN_CONDITION},
                };
            }
        }
    }
    if (restrictions == 0 && policy.enforce_audience) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::AUDIENCE,
            .message = "the assertion has no audience restriction",
            .data = ConditionErrorData{.check = ConditionCheck::AUDIENCE},
        };
    }
}

// The request and time values for the bearer confirmation check.
struct ConfirmationCheck {
    const std::string &request_id;
    const std::string &recipient;
    int64_t now;
    int64_t skew;
};

// The saml:Subject of an assertion must have one bearer confirmation at least that is for
// the local entity, for this request, and valid at this time. Returns the first one.
static xml::Node check_subject_confirmation(xml::Node assertion, const ConfirmationCheck &check) {
    // With no subject, the loop runs zero times and the function refuses the assertion.
    xml::Node subject =
        assertion.expect_at_most_one_child(xml::SAML.Subject, ErrorDetail::ASSERTION)
            .value_or(xml::MISSING);
    std::string failure = "the assertion has no bearer subject confirmation";
    for (xml::Node confirmation : subject.children(xml::SAML.SubjectConfirmation)) {
        if (confirmation.attr("Method").transform(trim).value_or("") != METHOD_BEARER) {
            continue;
        }
        if (confirmation.count(xml::SAML.SubjectConfirmationData) != 1) {
            failure = "a bearer subject confirmation has no data";
            continue;
        }
        xml::Node data = confirmation.expect_one_child(xml::SAML.SubjectConfirmationData,
                                                       ErrorDetail::ASSERTION);

        // Web SSO 4.1.4.3: the Recipient is the ACS that received the response, not just
        // any ACS of the local entity.
        if (data.attr("Recipient").transform(trim).value_or("") != check.recipient) {
            failure = "the recipient of the subject confirmation is not the assertion "
                      "consumer service that received the response";
            continue;
        }
        std::optional<int64_t> not_on_or_after =
            data.attr("NotOnOrAfter").transform(trim).transform(expect_unix_seconds);
        if (!not_on_or_after.has_value() || not_on_or_after.value() <= check.now - check.skew) {
            failure = "the subject confirmation is not valid at this time";
            continue;
        }
        // SAML: a bearer confirmation for a web browser login has no NotBefore.
        if (data.attr("NotBefore").has_value()) {
            failure = "the subject confirmation has a NotBefore";
            continue;
        }
        std::optional<std::string_view> in_response_to = data.attr("InResponseTo");
        if (check.request_id.empty() && in_response_to.has_value()) {
            failure = "the subject confirmation answers a request that the caller did not give";
            continue;
        }
        if (!check.request_id.empty() && in_response_to != check.request_id) {
            failure = "the subject confirmation does not answer the request of the caller";
            continue;
        }
        return confirmation;
    }
    throw Refusal{
        .reason = ErrorReason::CONDITION,
        .detail = ConditionCheck::SUBJECT_CONFIRMATION,
        .message = failure,
        .data = ConditionErrorData{.check = ConditionCheck::SUBJECT_CONFIRMATION},
    };
}

std::string required_recipient(const Requirement &requirement) {
    return std::visit([](const auto &form) { return form.recipient; }, requirement);
}

std::string required_issuer(const Requirement &requirement) {
    return std::visit([](const auto &form) { return form.issuer; }, requirement);
}

// True if the requirement has the mode "solicited".
static bool requirement_is_solicited(const Requirement &requirement) {
    return std::holds_alternative<Solicited>(requirement);
}

// True if the requirement has the mode "unsolicited".
static bool requirement_is_unsolicited(const Requirement &requirement) {
    return std::holds_alternative<Unsolicited>(requirement);
}

// The ID of the request that the message must answer, or "" for the mode "unsolicited".
static std::string required_request_id(const Requirement &requirement) {
    if (const Solicited *solicited = std::get_if<Solicited>(&requirement)) {
        return solicited->request_id;
    }
    return "";
}

std::vector<CheckedAssertion> check_response(const VerifiedMessage &message,
                                             const Requirement &requirement,
                                             const CheckPolicy &policy) {
    std::string request_id = required_request_id(requirement);
    std::string recipient = required_recipient(requirement);
    xml::Node root = xml::root_of(message.document.get());
    int64_t now = policy.now;
    int64_t skew = policy.clock_skew_seconds;

    check_identity(root, now, skew);
    check_message_age(root, policy);

    // A response always needs a verified signature: on the root, or on an assertion. With
    // no assertions, the policy for assertions is true for each response, and nothing in
    // the response would be from its issuer.
    bool signed_assertion = false;
    for (xml::Node assertion : top_assertions(message)) {
        signed_assertion = signed_assertion || has_verified_signature(message, assertion);
    }
    if (!message.root_signed && !signed_assertion) {
        throw Refusal{
            .reason = ErrorReason::SIGNATURE,
            .detail = error_detail_from_signature_reason(SignatureReason::NOT_SIGNED),
            .message = "the response has no verified signature on its root or on an "
                       "assertion",
        };
    }

    // Destination: an assertion consumer service of the local entity.
    std::optional<std::string_view> destination = root.attr("Destination").transform(trim);
    if (destination.has_value()) {
        if (!is_local_endpoint(destination.value(), EndpointKind::ASSERTION_CONSUMER_SERVICE,
                               policy)) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::DESTINATION,
                .message = "the destination is not an endpoint of the local entity",
                .data = ConditionErrorData{.check = ConditionCheck::DESTINATION},
            };
        }
    } else if (message.root_signed && policy.enforce_destination_when_signed) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::DESTINATION,
            .message = "a signed message has no Destination",
            .data = ConditionErrorData{.check = ConditionCheck::DESTINATION},
        };
    }

    // InResponseTo. A response with no request is a login that the identity provider
    // starts: the settings must permit it. The caller cannot permit it.
    if (requirement_is_unsolicited(requirement) && !policy.allow_unsolicited) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::IN_RESPONSE_TO,
            .message = "a response with no request is not permitted",
            .data = ConditionErrorData{.check = ConditionCheck::IN_RESPONSE_TO},
        };
    }
    check_in_response_to(root, request_id);

    // The rules of the profile of the issuer, including the optional authentication-context
    // requirement. The profile layer decides the rule IDs.
    profiles::check_response(message.profile, message, requirement);
    profiles::check_authn_context(message.profile, message, requirement);
    profiles::check_required_attributes(message.profile, message, requirement);

    // A response that is not a success has no assertions in the result: no more checks.
    std::vector<CheckedAssertion> checked;
    if (status_code(root) != STATUS_SUCCESS) {
        return checked;
    }

    std::vector<xml::Node> assertions = top_assertions(message);
    if (assertions.empty()) {
        // Each assertion was removed, or the response has none.
        throw Refusal{
            .reason = ErrorReason::SIGNATURE,
            .detail = ErrorDetail::NO_ASSERTION,
            .message = "the response has no assertion that a verified signature covers",
        };
    }
    bool authn_statement = false;
    for (xml::Node assertion : assertions) {
        check_identity(assertion, now, skew);
        check_conditions(assertion, policy);
        checked.push_back({
            .assertion = assertion,
            .confirmation = check_subject_confirmation(assertion,
                                                       {
                                                           .request_id = request_id,
                                                           .recipient = recipient,
                                                           .now = now,
                                                           .skew = skew,
                                                       }),
        });
        for (xml::Node statement : assertion.children(xml::SAML.AuthnStatement)) {
            authn_statement = true;
            std::optional<int64_t> session_end = statement.attr("SessionNotOnOrAfter")
                                                     .transform(trim)
                                                     .transform(expect_unix_seconds);
            if (session_end.has_value() && session_end.value() <= now - skew) {
                throw Refusal{
                    .reason = ErrorReason::CONDITION,
                    .detail = ConditionCheck::TIME,
                    .message = "the session of the authentication statement is over",
                    .data = ConditionErrorData{.check = ConditionCheck::TIME},
                };
            }
        }
    }
    if (!authn_statement && policy.enforce_authn_statement) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::AUTHN_STATEMENT,
            .message = "the response has no authentication statement",
            .data = ConditionErrorData{.check = ConditionCheck::AUTHN_STATEMENT},
        };
    }
    return checked;
}

// The Destination of a message must be an endpoint of the local entity of the kind `kind`.
// A signed message must have a Destination. Only a logout response can go to the
// ResponseLocation of the endpoint: a logout request goes to the Location.
static void check_destination(const VerifiedMessage &message, EndpointKind kind,
                              const CheckPolicy &policy, bool allow_response_location) {
    std::optional<std::string_view> destination =
        xml::root_of(message.document.get()).attr("Destination").transform(trim);
    if (!destination.has_value()) {
        if (message.root_signed && policy.enforce_destination_when_signed) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::DESTINATION,
                .message = "a signed message has no Destination",
                .data = ConditionErrorData{.check = ConditionCheck::DESTINATION},
            };
        }
        return;
    }
    for (const Endpoint &endpoint : policy.local_entity.endpoints) {
        if (endpoint.kind != kind) {
            continue;
        }
        if (endpoint.location == destination.value()) {
            return;
        }
        if (allow_response_location && endpoint.response_location == destination.value()) {
            return;
        }
    }
    throw Refusal{
        .reason = ErrorReason::CONDITION,
        .detail = ConditionCheck::DESTINATION,
        .message = "the destination is not an endpoint of the local entity",
        .data = ConditionErrorData{.check = ConditionCheck::DESTINATION},
    };
}

Endpoint check_authn_request(const VerifiedMessage &message, const CheckPolicy &policy) {
    xml::Node root = xml::root_of(message.document.get());
    check_identity(root, policy.now, policy.clock_skew_seconds);
    check_message_age(root, policy);
    check_destination(message, EndpointKind::SINGLE_SIGN_ON_SERVICE, policy, false);

    // SAML core 3.4.1.1: the SPNameQualifier of NameIDPolicy is the requester (or an
    // affiliation of it, which this version does not have). A signature shows who sent
    // the request, and not that it can ask for a name ID of a different entity.
    std::optional<xml::Node> name_id_policy = root.find_child(xml::SAMLP.NameIDPolicy);
    if (name_id_policy.has_value()) {
        std::optional<std::string_view> qualifier =
            name_id_policy.value().attr("SPNameQualifier").transform(trim);
        if (qualifier.has_value() && qualifier.value() != message.issuer) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::NAME_ID_POLICY,
                .message = "the SPNameQualifier of the request is not the requester",
                .data = ConditionErrorData{.check = ConditionCheck::NAME_ID_POLICY},
            };
        }
    }

    // The assertion consumer services of the requester with the HTTP-POST binding: the
    // process sends a response only with that binding.
    std::vector<Endpoint> services;
    for (const Endpoint &endpoint : message.metadata.role.endpoints) {
        if (endpoint.kind == EndpointKind::ASSERTION_CONSUMER_SERVICE &&
            endpoint.binding == Binding::POST) {
            services.push_back(endpoint);
        }
    }

    std::optional<std::string_view> url = root.attr("AssertionConsumerServiceURL").transform(trim);
    std::optional<std::string_view> index =
        root.attr("AssertionConsumerServiceIndex").transform(trim);
    std::optional<std::string_view> binding = root.attr("ProtocolBinding").transform(trim);
    if (binding.has_value() && binding.value() != binding_uri(Binding::POST)) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::ASSERTION_CONSUMER_SERVICE,
            .message = "the request asks for a binding that is not HTTP-POST",
            .data = ConditionErrorData{.check = ConditionCheck::ASSERTION_CONSUMER_SERVICE},
        };
    }
    if (url.has_value() && index.has_value()) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::ASSERTION_CONSUMER_SERVICE,
            .message = "the request has a URL and an index",
            .data = ConditionErrorData{.check = ConditionCheck::ASSERTION_CONSUMER_SERVICE},
        };
    }
    // The URL of a request can come from a request with no signature. A response must go
    // only to an endpoint that the metadata of the requester has.
    if (url.has_value()) {
        for (const Endpoint &endpoint : services) {
            if (endpoint.location == url.value()) {
                return endpoint;
            }
        }
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::ASSERTION_CONSUMER_SERVICE,
            .message = "the URL of the request is not in the metadata of the requester",
            .data = ConditionErrorData{.check = ConditionCheck::ASSERTION_CONSUMER_SERVICE},
        };
    }
    if (index.has_value()) {
        for (const Endpoint &endpoint : services) {
            if (endpoint.index.has_value() &&
                std::to_string(endpoint.index.value()) == index.value()) {
                return endpoint;
            }
        }
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::ASSERTION_CONSUMER_SERVICE,
            .message = "the index of the request is not in the metadata of the requester",
            .data = ConditionErrorData{.check = ConditionCheck::ASSERTION_CONSUMER_SERVICE},
        };
    }
    std::optional<Endpoint> service = default_endpoint(services);
    if (!service.has_value()) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::ASSERTION_CONSUMER_SERVICE,
            .message = "the metadata of the requester has no assertion consumer service",
            .data = ConditionErrorData{.check = ConditionCheck::ASSERTION_CONSUMER_SERVICE},
        };
    }
    return service.value();
}

void check_logout(const VerifiedMessage &message, const Requirement &requirement,
                  const CheckPolicy &policy) {
    xml::Node root = xml::root_of(message.document.get());
    int64_t now = policy.now;
    int64_t skew = policy.clock_skew_seconds;
    if (message.issuer != required_issuer(requirement)) {
        throw Refusal{
            .reason = ErrorReason::ISSUER,
            .detail = ErrorDetail::NOT_EXPECTED,
            .message = "the issuer of the message is not the expected issuer",
            .data = IssuerErrorData{.entity = message.issuer},
        };
    }
    check_identity(root, now, skew);
    check_message_age(root, policy);
    check_destination(message, EndpointKind::SINGLE_LOGOUT_SERVICE, policy,
                      message.root_name == "LogoutResponse");

    bool solicited = requirement_is_solicited(requirement);
    if (message.root_name == "LogoutResponse") {
        // A logout response is the answer to a request of the caller.
        if (!solicited) {
            throw Refusal{
                .reason = ErrorReason::CONDITION,
                .detail = ConditionCheck::IN_RESPONSE_TO,
                .message = "a logout response needs the request of the caller",
                .data = ConditionErrorData{.check = ConditionCheck::IN_RESPONSE_TO},
            };
        }
        check_in_response_to(root, required_request_id(requirement));
        status_code(root);
        return;
    }
    if (solicited) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::IN_RESPONSE_TO,
            .message = "the caller waits for a logout response, and the message is a "
                       "logout request",
            .data = ConditionErrorData{.check = ConditionCheck::IN_RESPONSE_TO},
        };
    }
    std::optional<int64_t> not_on_or_after =
        root.attr("NotOnOrAfter").transform(trim).transform(expect_unix_seconds);
    if (not_on_or_after.has_value() && not_on_or_after.value() <= now - skew) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::TIME,
            .message = "the logout request is not valid at this time",
            .data = ConditionErrorData{.check = ConditionCheck::TIME},
        };
    }
}
