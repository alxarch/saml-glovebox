// The one error type of the program. A function throws a Refusal when it cannot do a
// request. The request loop catches it and writes it as a JSON-RPC error. A function below
// makes each common kind of Refusal: no position of one value can be mistaken for another,
// because the stable fields have their own types. A rare kind is a struct literal.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "words.hpp"

// The JSON-RPC error codes. SPECIFICATION.md, section 12.1.
inline constexpr int32_t CODE_PARSE_ERROR = static_cast<int32_t>(ErrorCode::PARSE_ERROR);
inline constexpr int32_t CODE_INVALID_REQUEST = static_cast<int32_t>(ErrorCode::INVALID_REQUEST);
inline constexpr int32_t CODE_METHOD_NOT_FOUND = static_cast<int32_t>(ErrorCode::METHOD_NOT_FOUND);
inline constexpr int32_t CODE_INVALID_PARAMS = static_cast<int32_t>(ErrorCode::INVALID_PARAMS);
inline constexpr int32_t CODE_INTERNAL_ERROR = static_cast<int32_t>(ErrorCode::INTERNAL_ERROR);
inline constexpr int32_t CODE_LIMIT = static_cast<int32_t>(ErrorCode::LIMIT);
inline constexpr int32_t CODE_MALFORMED = static_cast<int32_t>(ErrorCode::MALFORMED);
inline constexpr int32_t CODE_SIGNATURE = static_cast<int32_t>(ErrorCode::SIGNATURE);
inline constexpr int32_t CODE_METADATA = static_cast<int32_t>(ErrorCode::METADATA);
inline constexpr int32_t CODE_CONDITION = static_cast<int32_t>(ErrorCode::CONDITION);
inline constexpr int32_t CODE_ISSUER = static_cast<int32_t>(ErrorCode::ISSUER);
inline constexpr int32_t CODE_UNSUPPORTED = static_cast<int32_t>(ErrorCode::UNSUPPORTED);
inline constexpr int32_t CODE_STATUS = static_cast<int32_t>(ErrorCode::STATUS);

// The fields that only one kind of error has. NoErrorData is the common case.
struct NoErrorData {};

struct MetadataErrorData {
    MetadataCause cause;
    std::string entity;
    std::string path;
};

struct ConditionErrorData {
    ConditionCheck check;
};

struct IssuerErrorData {
    std::string entity;
};

// A response that the process verified and that is not a success: the identity provider
// reports a failed login.
struct StatusErrorData {
    // True if a verified signature covers the root of the response, and so its status. If
    // false, the other members are empty: an attacker can write the status of a root with
    // no signature.
    bool root_signed = false;
    std::string code;
    // The status codes in the first one, from the outer one to the inner one.
    std::vector<std::string> sub_codes;
    std::optional<std::string> message;
    // The encrypted elements of the response that stay encrypted, as in a result.
    int64_t not_decrypted = 0;
};

using RefusalData = std::variant<NoErrorData, MetadataErrorData, ConditionErrorData,
                                 IssuerErrorData, StatusErrorData>;

// The stable detail of a refusal: a general detail word, a metadata cause, a condition
// check or a rule ID when the detail names the rule.
using RefusalDetail = std::variant<ErrorDetail, MetadataCause, ConditionCheck, ErrorRule>;

// [[nodiscard]]: a call of a function below without its `throw` does not compile.
struct [[nodiscard]] Refusal {
    // The reason of the refusal, for example ErrorReason::LIMIT. It is `data.reason` of the
    // error, and it gives the JSON-RPC code.
    ErrorReason reason;
    // A stable word for the exact cause. It is `data.detail` of the error.
    RefusalDetail detail;
    // English text for the operator. It can name the element or rule that failed, but it
    // must not contain a private key or decrypted data, and the caller must not show it to
    // the user. It is not the machine contract; reason, detail and rule are.
    std::string message;
    // The stable rule, for example ErrorRule::SAML2INT_SDP_IDP09. Nothing when no rule is
    // responsible. It is `data.rule` of the error.
    std::optional<ErrorRule> rule = std::nullopt;
    // The fields of the error kind: nothing, metadata, condition or issuer.
    RefusalData data = NoErrorData{};
};

// ---- The common refusals ----
//
// Each function returns the Refusal, and the caller throws it: `throw malformed_error(...)`.
// The form with `rule` is for a refusal that a rule with an ID causes; the rule is nothing when
// the profile has no rule for it.

// The process cannot do its own work: a library failed, or the process has a defect.
Refusal internal_error(ErrorDetail detail, std::string message);
Refusal internal_error(ErrorDetail detail, std::optional<ErrorRule> rule, std::string message);

// The message, the metadata or the feed does not have the correct shape.
Refusal malformed_error(ErrorDetail detail, std::string message);

// A limit of the process is exceeded.
Refusal limit_error(ErrorDetail detail, std::string message);

// The response is not a success. This is not a fault of the message: the caller has the
// answer of the identity provider, and no login.
Refusal status_error(StatusErrorData data, std::string message);

// The message has a form that SAML permits and that the process does not support.
Refusal unsupported_error(ErrorDetail detail, std::string message);

// A signature is missing, not permitted or not correct.
Refusal signature_error(ErrorDetail detail, std::string message);
Refusal signature_error(ErrorDetail detail, std::optional<ErrorRule> rule, std::string message);

// A parameter of the request is not correct.
Refusal invalid_params(ErrorDetail detail, std::string message);
Refusal invalid_params(ErrorDetail detail, std::optional<ErrorRule> rule, std::string message);

// A parameter breaks the rule `rule`, and the detail is the ID of that rule.
Refusal invalid_params_rule(ErrorRule rule, std::string message);

// A verified message does not agree with the check `check`. The check is the detail and
// `data.check`.
Refusal condition_error(ConditionCheck check, std::string message);
Refusal condition_error(ConditionCheck check, std::optional<ErrorRule> rule, std::string message);

// The metadata of an entity cannot be used. The cause of `data` is the detail and
// `data.cause`.
Refusal metadata_error(MetadataErrorData data, std::string message);
Refusal metadata_error(MetadataErrorData data, std::optional<ErrorRule> rule, std::string message);

// The issuer `entity` of a message is not the correct one.
Refusal issuer_error(ErrorDetail detail, std::string entity, std::string message);

// The word of the detail in data.detail.
std::string_view refusal_detail_text(const RefusalDetail &detail);

// True if the detail is the given detail word.
bool refusal_detail_is(const RefusalDetail &detail, ErrorDetail value);

// The detail of a signature reason, for an error that a signature examination causes.
ErrorDetail error_detail_from_signature_reason(SignatureReason reason);

// An error at the start of the process: a setting, the descriptor or a key is not correct.
// main() writes the message to stderr and stops with the status 2.
struct StartError {
    std::string message;
};
