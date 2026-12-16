// The SAML checks of a verified response: the meaning of the message, after its signatures.
// SPECIFICATION.md, section 6.6. A check that fails throws the Refusal "condition" with the
// name of the check, and the caller gets no content of the message.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "descriptor.hpp"
#include "verify.hpp"
#include "xml/xml.hpp"

// One assertion of a Response that passed the checks, and its bearer subject confirmation
// that passed them.
struct CheckedAssertion {
    xml::Node assertion;
    xml::Node confirmation;
};

// The policy and the data of the checks of one incoming message. The caller gives the
// local entity, the limits of time and the flags of the settings; the checks read no
// process state.
struct CheckPolicy {
    const RoleDescriptor &local_entity;
    int64_t clock_skew_seconds = 0;
    int64_t max_message_age_seconds = 0;
    bool allow_unsolicited = false;
    bool enforce_audience = true;
    bool enforce_destination_when_signed = true;
    bool enforce_authn_statement = true;
    // The present time, captured once for the request.
    int64_t now = 0;
};

// Does the checks of a Response. `requirement` tells if the response must answer a request
// of the caller. An unsolicited response needs the setting `checks.allow_unsolicited`.
// Returns each assertion that is in no other assertion, with its confirmation that passed
// the checks. A response that is not a success has none.
std::vector<CheckedAssertion> check_response(const VerifiedMessage &message,
                                             const Requirement &requirement,
                                             const CheckPolicy &policy);

// Does the checks of an AuthnRequest, and returns the assertion consumer service of the
// metadata of the requester that the request selects: by URL, by index, or the default.
// The response goes to that endpoint. A URL or an index that the metadata does not have
// throws the Refusal "condition".
Endpoint check_authn_request(const VerifiedMessage &message, const CheckPolicy &policy);

// Does the checks of a LogoutRequest or a LogoutResponse. A LogoutResponse must answer the
// logout request of the caller: the mode "solicited". A LogoutRequest answers no request:
// the mode "unsolicited".
void check_logout(const VerifiedMessage &message, const Requirement &requirement,
                  const CheckPolicy &policy);

// The issuer that `requirement` requires, or "" for each issuer.
std::string required_issuer(const Requirement &requirement);
std::string required_recipient(const Requirement &requirement);
